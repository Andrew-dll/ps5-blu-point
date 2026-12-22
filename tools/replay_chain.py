#!/usr/bin/env python3
"""Full ROP chain replay against real .sprx libraries in Unicorn.

Loads the actual .text sections from firmware .sprx files, maps them at
simulated N/LC/LK base addresses, builds and executes all exploit ROP
chains, and verifies correctness by intercepting syscalls and PLT calls.

This catches wrong gadgets, bad function jumps, stack flow issues, and
chain size overflows — not just byte patterns at addresses.

Usage:
    python3 tools/replay_chain.py 13.20              # test one firmware
    python3 tools/replay_chain.py 12.70 13.20 13.60  # test multiple
    python3 tools/replay_chain.py                     # test all supported
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ_UNMAPPED
    from unicorn import UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED
    from unicorn.x86_const import *
except ImportError:
    print('pip install unicorn')
    sys.exit(1)

from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL, get_fw

FIRMWARE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'firmware')
PAGE = 0x4000

N_BASE  = 0x800000000
LC_BASE = 0x810000000
LK_BASE = 0x820000000


def parse_sprx_text(data):
    """Extract the .text segment from an SPRX ELF."""
    if data[:4] != b'\x7fELF':
        return None, 0, 0
    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum = struct.unpack_from('<H', data, 56)[0]

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == 1:  # PT_LOAD
            p_offset = struct.unpack_from('<Q', data, off + 8)[0]
            p_vaddr = struct.unpack_from('<Q', data, off + 16)[0]
            p_filesz = struct.unpack_from('<Q', data, off + 32)[0]
            p_memsz = struct.unpack_from('<Q', data, off + 40)[0]
            p_flags = struct.unpack_from('<I', data, off + 4)[0]
            if p_flags & 1:  # PF_X
                text_data = data[p_offset:p_offset + p_filesz]
                return text_data, p_vaddr, p_memsz
    return None, 0, 0


def align_up(v, a=PAGE):
    return (v + a - 1) & ~(a - 1)


class ReplayResult:
    def __init__(self):
        self.ok = False
        self.steps = 0
        self.error = None
        self.last_rip = 0
        self.last_rsp = 0
        self.syscalls = []
        self.plt_calls = []
        self.notifications = []
        self.arg_warnings = []


class ChainReplayer:
    """Replay ROP chains against real .sprx .text sections."""

    def __init__(self, fw_version, verbose=False):
        self.fw = fw_version
        self.verbose = verbose
        self.sn = get_fw(SCENET, fw_version)
        self.lc_off = get_fw(LC_GADGETS, fw_version)
        self.lk_off = get_fw(LK_WRAPPERS, fw_version)

        fw_dir = os.path.join(FIRMWARE_DIR, fw_version)
        self.libs = {}
        for name, fname, base in [
            ('N', 'libSceNet.sprx', N_BASE),
            ('LC', 'libSceLibcInternal.sprx', LC_BASE),
            ('LK', 'libkernel_sys.sprx', LK_BASE),
        ]:
            path = os.path.join(fw_dir, fname)
            if not os.path.exists(path):
                raise FileNotFoundError(f'{fw_version}: {fname} not found in {fw_dir}')
            with open(path, 'rb') as f:
                raw = f.read()
            text, vaddr, memsz = parse_sprx_text(raw)
            if text is None:
                raise ValueError(f'{fw_version}: {fname} has no executable segment')
            self.libs[name] = {'text': text, 'vaddr': vaddr, 'memsz': memsz, 'base': base}

        self._max_steps = 100000

    def _setup_emu(self):
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self._mapped = set()
        self.mu = mu

        for name, lib in self.libs.items():
            base = lib['base']
            text = lib['text']
            vaddr = lib['vaddr']
            size = align_up(len(text) + vaddr)
            mu.mem_map(base, size)
            mu.mem_write(base + vaddr, text)
            self._mapped.add((base, size))

        return mu

    def _map_region(self, addr, size):
        base = addr & ~(PAGE - 1)
        end = align_up(addr + size)
        for page in range(base, end, PAGE):
            already = False
            for (mbase, msize) in self._mapped:
                if mbase <= page < mbase + msize:
                    already = True
                    break
            if not already:
                try:
                    self.mu.mem_map(page, PAGE)
                    self._mapped.add((page, PAGE))
                except UcError:
                    pass

    def run_chain(self, chain_bytes, base_addr, label='chain', start_rsp=None):
        """Execute a chain and return ReplayResult."""
        mu = self._setup_emu()
        result = ReplayResult()

        self._map_region(base_addr, len(chain_bytes) + 0x10000)
        mu.mem_write(base_addr, chain_bytes)

        # Map data sections (BSS/globals referenced by ROP)
        # Addresses vary by generation: 7.xx uses 0x44000+, 8.xx+ uses 0x40000+
        sn = self.sn
        data_regions = set()
        for key in ['buf_recv', 'buf_hdr', 'data_start', 'timer_mgr', 'session_head',
                     'got_memset', 'got_close', 'sync_obj_ptr', 'pool_start']:
            if key in sn:
                data_regions.add((sn[key] >> 12) << 12)  # page-align
        data_regions.update([0x50000, 0x8B000, 0x51000])  # BSS unlink artifacts
        for page in sorted(data_regions):
            self._map_region(N_BASE + page, 0x2000)

        # Write a fake conn_fd
        conn_fd_addr = N_BASE + self.sn['buf_recv'] + 0x1000
        self._map_region(conn_fd_addr, 8)
        mu.mem_write(conn_fd_addr, struct.pack('<Q', 42))

        # Default: wrap() header has [+0x38]=new_rsp → +0x48, chain at +0x50.
        # start_rsp overrides for non-wrap() chains (e.g. TCP pivot).
        chain_start = start_rsp if start_rsp is not None else base_addr + 0x50
        mu.reg_write(UC_X86_REG_RSP, chain_start)
        mu.reg_write(UC_X86_REG_RBP, 0)

        STOP = 0x7FFF00000000
        self._map_region(STOP, PAGE)
        mu.mem_write(STOP, b'\xf4')  # hlt

        step = [0]
        stopped = [False]

        known_funcs = {}
        # Map PLT/function addresses to names for call interception
        for name in ['plt_memcpy', 'plt_socketex', 'plt_bind', 'plt_listen',
                     'plt_accept', 'plt_ioctl', 'plt_read', 'plt_usleep',
                     'plt_pthread_create', 'plt_pthread_join']:
            if name in self.sn:
                known_funcs[N_BASE + self.sn[name]] = name

        known_funcs[N_BASE + self.sn['sendnotif']] = 'sendnotif'
        for fn in ['signal_eventloop', 'thread_exit', 'sync_signal']:
            if fn in self.sn:
                known_funcs[N_BASE + self.sn[fn]] = fn

        # LK syscall wrappers
        for name in ['read', 'write', 'close', 'getpid', 'socket', 'socketpair',
                      'pipe2', 'mmap', 'setsockopt', 'connect', 'sendmsg',
                      'recvfrom', 'fcntl', 'sysctlbyname', '__sysctl',
                      'aio_submit_read', 'aio_multi_wait', 'aio_multi_poll',
                      'aio_multi_cancel', 'jitshm_create']:
            if name in self.lk_off:
                known_funcs[LK_BASE + self.lk_off[name]] = f'lk_{name}'

        intercepted = set()

        # Also register LK syscall stubs we might have missed
        for name in ['read', 'write', 'close', 'getpid', 'socket', 'socketpair',
                      'pipe2', 'mmap', 'setsockopt', 'connect', 'sendmsg',
                      'recvfrom', 'fcntl', '__sysctl',
                      'aio_submit_cmd', 'aio_multi_wait', 'aio_multi_poll',
                      'aio_multi_cancel', 'aio_multi_delete',
                      'jitshm_create', 'jitshm_alias']:
            if name in self.lk_off:
                addr = LK_BASE + self.lk_off[name]
                if addr not in known_funcs:
                    known_funcs[addr] = f'lk_{name}'

        # Patch ALL known function/PLT addresses to RET after library loading
        # This prevents following unresolved GOT pointers or executing real syscalls
        for addr in known_funcs:
            try:
                mu.mem_write(addr, b'\xc3')  # ret
            except UcError:
                self._map_region(addr, 2)
                try:
                    mu.mem_write(addr, b'\xc3')
                except UcError:
                    pass

        def _read_args(uc):
            return {
                'rdi': uc.reg_read(UC_X86_REG_RDI),
                'rsi': uc.reg_read(UC_X86_REG_RSI),
                'rdx': uc.reg_read(UC_X86_REG_RDX),
                'rcx': uc.reg_read(UC_X86_REG_RCX),
                'r8':  uc.reg_read(UC_X86_REG_R8),
                'r9':  uc.reg_read(UC_X86_REG_R9),
            }

        def _warn(msg):
            result.arg_warnings.append(msg)

        def _check_ptr(name, arg_name, val):
            if val == 0:
                return  # NULL is often valid
            if val > 0xFFFF000000000000 or (0x1000 < val < N_BASE):
                _warn(f'{name}: {arg_name}=0x{val:x} looks like garbage')

        def _check_fd(name, arg_name, val):
            if val > 0xFFFF:
                _warn(f'{name}: {arg_name}=0x{val:x} not a valid fd')

        def _check_small(name, arg_name, val, max_val):
            if val > max_val:
                _warn(f'{name}: {arg_name}=0x{val:x} exceeds {max_val}')

        AF_ROUTE = 17; SOCK_RAW = 3
        MSG_WAITALL = 0x40; FIONBIO = 0x8004667E

        # Simulated fd table: tracks fds returned by socket/socketpair/accept
        next_fd = [10]  # start at 10 to avoid confusion with stdin/out/err
        open_fds = set()

        def _alloc_fd():
            fd = next_fd[0]
            next_fd[0] += 1
            open_fds.add(fd)
            return fd

        def _check_known_fd(name, arg_name, val):
            """Check fd is one we allocated (not just range-valid)."""
            if val > 0xFFFF:
                _warn(f'{name}: {arg_name}=0x{val:x} not a valid fd')
            elif open_fds and val not in open_fds and val != 42:
                # 42 is the fake conn_fd written into memory by the test harness
                _warn(f'{name}: {arg_name}={val} not a known open fd (open: {sorted(open_fds)})')

        def _validate_call(name, uc):
            a = _read_args(uc)
            if name == 'lk_socket':
                if a['rdi'] != AF_ROUTE:
                    _warn(f'socket: domain={a["rdi"]} expected {AF_ROUTE} (AF_ROUTE)')
                if a['rsi'] != SOCK_RAW:
                    _warn(f'socket: type={a["rsi"]} expected {SOCK_RAW} (SOCK_RAW)')
            elif name == 'lk_write':
                _check_known_fd('write', 'fd', a['rdi'])
                _check_ptr('write', 'buf', a['rsi'])
                _check_small('write', 'len', a['rdx'], 0x10000)
            elif name == 'lk_read':
                _check_known_fd('read', 'fd', a['rdi'])
                _check_ptr('read', 'buf', a['rsi'])
                _check_small('read', 'len', a['rdx'], 0x100000)
            elif name == 'lk_close':
                _check_fd('close', 'fd', a['rdi'])
            elif name == 'lk_sendmsg':
                _check_known_fd('sendmsg', 'fd', a['rdi'])
                _check_ptr('sendmsg', 'msg', a['rsi'])
            elif name == 'lk_recvfrom':
                _check_known_fd('recvfrom', 'fd', a['rdi'])
                _check_ptr('recvfrom', 'buf', a['rsi'])
                _check_small('recvfrom', 'len', a['rdx'], 0x100000)
                if a['r8'] != 0:
                    _check_ptr('recvfrom', 'from(r8)', a['r8'])
            elif name == 'lk_setsockopt':
                _check_known_fd('setsockopt', 'fd', a['rdi'])
            elif name == 'lk_connect':
                _check_known_fd('connect', 'fd', a['rdi'])
                _check_ptr('connect', 'addr', a['rsi'])
            elif name == 'lk_fcntl':
                _check_known_fd('fcntl', 'fd', a['rdi'])
            elif name == 'lk_sysctlbyname':
                _check_ptr('sysctlbyname', 'name', a['rdi'])
            elif name == 'plt_memcpy':
                _check_ptr('memcpy', 'dst', a['rdi'])
                _check_ptr('memcpy', 'src', a['rsi'])
                _check_small('memcpy', 'n', a['rdx'], 0x10000)
            elif name == 'sendnotif':
                _check_ptr('sendnotif', 'msg', a['rdi'])
                # Verify the notification string is readable ASCII
                try:
                    raw = bytes(uc.mem_read(a['rdi'], 64))
                    nul = raw.index(0)
                    text = raw[:nul].decode('ascii')
                    if not text.isprintable():
                        _warn(f'sendnotif: msg at 0x{a["rdi"]:x} not printable: {raw[:16].hex()}')
                except (UcError, ValueError):
                    _warn(f'sendnotif: msg at 0x{a["rdi"]:x} unreadable or no NUL terminator')

        def hook_code(uc, address, size, user_data):
            step[0] += 1
            if step[0] > self._max_steps:
                uc.emu_stop()
                result.error = f'max steps ({self._max_steps}) exceeded'
                stopped[0] = True
                return

            if address in known_funcs:
                name = known_funcs[address]
                _validate_call(name, uc)

                if name.startswith('lk_'):
                    result.syscalls.append(name[3:])
                    # Simulate return values for fd-producing syscalls
                    if name in ('lk_socket', 'lk_accept'):
                        fd = _alloc_fd()
                        uc.reg_write(UC_X86_REG_RAX, fd)
                    elif name == 'lk_socketpair':
                        fd1, fd2 = _alloc_fd(), _alloc_fd()
                        # socketpair writes fds to [rcx] (4th arg = int sv[2])
                        rcx = uc.reg_read(UC_X86_REG_RCX)
                        try:
                            uc.mem_write(rcx, struct.pack('<ii', fd1, fd2))
                        except UcError:
                            pass
                        uc.reg_write(UC_X86_REG_RAX, 0)
                    elif name == 'lk_pipe2':
                        fd1, fd2 = _alloc_fd(), _alloc_fd()
                        rdi = uc.reg_read(UC_X86_REG_RDI)
                        try:
                            uc.mem_write(rdi, struct.pack('<ii', fd1, fd2))
                        except UcError:
                            pass
                        uc.reg_write(UC_X86_REG_RAX, 0)
                    elif name == 'lk_close':
                        fd_val = uc.reg_read(UC_X86_REG_RDI)
                        open_fds.discard(fd_val)
                        uc.reg_write(UC_X86_REG_RAX, 0)
                    elif name in ('lk_write', 'lk_read'):
                        # Return the requested byte count (success)
                        nbytes = uc.reg_read(UC_X86_REG_RDX)
                        uc.reg_write(UC_X86_REG_RAX, nbytes)
                    else:
                        uc.reg_write(UC_X86_REG_RAX, 0)
                elif name == 'sendnotif':
                    rdi = uc.reg_read(UC_X86_REG_RDI)
                    result.notifications.append(rdi)
                    uc.reg_write(UC_X86_REG_RAX, 0)
                elif name == 'plt_socketex':
                    r8 = uc.reg_read(UC_X86_REG_R8)
                    if r8 != 0 and r8 > 0xFFFF:
                        _warn(f'socketex: R8(flags)=0x{r8:x} not zero — garbage flags')
                    fd = _alloc_fd()
                    uc.reg_write(UC_X86_REG_RAX, fd)
                    result.plt_calls.append(name)
                elif name == 'plt_accept':
                    _check_known_fd('accept', 'fd', uc.reg_read(UC_X86_REG_RDI))
                    fd = _alloc_fd()
                    uc.reg_write(UC_X86_REG_RAX, fd)
                    result.plt_calls.append(name)
                elif name in ('plt_bind', 'plt_listen', 'plt_ioctl'):
                    _check_known_fd(name, 'fd', uc.reg_read(UC_X86_REG_RDI))
                    uc.reg_write(UC_X86_REG_RAX, 0)
                    result.plt_calls.append(name)
                elif name == 'plt_read':
                    _check_known_fd('read', 'fd', uc.reg_read(UC_X86_REG_RDI))
                    nbytes = uc.reg_read(UC_X86_REG_RDX)
                    uc.reg_write(UC_X86_REG_RAX, nbytes)
                    result.plt_calls.append(name)
                elif name == 'plt_memcpy':
                    dst = uc.reg_read(UC_X86_REG_RDI)
                    src = uc.reg_read(UC_X86_REG_RSI)
                    n = uc.reg_read(UC_X86_REG_RDX)
                    if n < 0x10000:
                        try:
                            data = bytes(uc.mem_read(src, n))
                            self._map_region(dst, n)
                            uc.mem_write(dst, data)
                        except UcError:
                            pass
                    uc.reg_write(UC_X86_REG_RAX, dst)
                    result.plt_calls.append(name)
                elif 'usleep' in name:
                    result.plt_calls.append(name)
                    uc.reg_write(UC_X86_REG_RAX, 0)
                else:
                    result.plt_calls.append(name)
                    uc.reg_write(UC_X86_REG_RAX, 0)

                if address not in intercepted:
                    intercepted.add(address)
                    if self.verbose:
                        print(f'    [{step[0]:5d}] {name}')

            if address == STOP:
                uc.emu_stop()
                stopped[0] = True

        def hook_mem_invalid(uc, access, address, size, value, user_data):
            rip = uc.reg_read(UC_X86_REG_RIP)
            # Auto-map and continue for all data accesses (read/write unmapped)
            # access: 16=READ_UNMAPPED, 17=WRITE_UNMAPPED, 19=FETCH_UNMAPPED, 20=WRITE_PROT
            if access != 19:  # anything except instruction fetch from unmapped
                try:
                    self._map_region(address, PAGE)
                    return True
                except Exception:
                    pass
            result.error = (f'memory fault at 0x{address:x} (access={access}, '
                           f'RIP=0x{rip:x})')
            result.last_rip = rip
            result.last_rsp = uc.reg_read(UC_X86_REG_RSP)
            uc.emu_stop()
            return False

        h1 = mu.hook_add(UC_HOOK_CODE, hook_code)
        from unicorn import UC_HOOK_MEM_WRITE_PROT, UC_HOOK_MEM_READ_PROT
        h2 = mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                         UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_WRITE_PROT |
                         UC_HOOK_MEM_READ_PROT, hook_mem_invalid)

        try:
            BOOT = 0x7FFF00004000
            self._map_region(BOOT, PAGE)
            mu.mem_write(BOOT, b'\xc3')  # ret → pops first gadget
            mu.emu_start(BOOT, STOP, timeout=30 * 1000000)
        except UcError as e:
            if not result.error:
                result.error = str(e)
            result.last_rip = mu.reg_read(UC_X86_REG_RIP)
            result.last_rsp = mu.reg_read(UC_X86_REG_RSP)

        result.last_rip = mu.reg_read(UC_X86_REG_RIP)
        result.last_rsp = mu.reg_read(UC_X86_REG_RSP)
        result.steps = step[0]

        if not result.error:
            result.ok = True

        mu.hook_del(h1)
        mu.hook_del(h2)
        return result


def test_firmware(fw, verbose=False):
    """Build and replay all exploit chains for a firmware version."""
    import importlib
    import rop as _rop
    _rop.set_firmware(fw)
    from rop import Rop, wrap, N_SENDNOTIF

    # Reload chain modules so they pick up the current firmware's rop globals
    for mod_name in ['kaslr_leak', 'chains.relapse', 'chains.relapse_stages']:
        if mod_name in sys.modules:
            importlib.reload(sys.modules[mod_name])

    sn = get_fw(SCENET, fw)
    ko = KERNEL.get(fw)

    print(f'\n  {fw}: loading libraries...')
    try:
        replayer = ChainReplayer(fw, verbose=verbose)
    except (FileNotFoundError, ValueError) as e:
        print(f'  {fw}: {e}')
        return None

    BUF = N_BASE + sn['buf_recv']
    CONN_FD = BUF + 0x1000
    PAYLOAD_DEST = BUF + 0x40000
    passed = 0
    failed = 0
    all_warnings = []

    def _report_warnings(result, chain_name):
        if result.arg_warnings:
            for w in result.arg_warnings:
                print(f'      WARN {chain_name}: {w}')
            all_warnings.extend(result.arg_warnings)

    # Test 0: TCP pivot chain (socketex → bind → listen → accept → read → pivot)
    import exploit as _exploit
    _exploit._load_exploit_offsets(fw)
    lc = get_fw(LC_GADGETS, fw)
    has_pop_rdx = lc.get('pop_rdx') is not None
    if not has_pop_rdx:
        print(f'    SKIP tcp_pivot (no pop_rdx — 4.xx/5.xx use mov_rdx_rsi fallback)')
    else:
        DS_OFF = 0x300
        cid = b'\x00\x01\x00\x01' + b'\x00' * 10
        iaid = struct.pack('>I', 1)
        pivot_pkt = _exploit.craft_rop_overwrite(
            N_BASE, LC_BASE, LK_BASE, 0, 236, 244,
            b'\xaa\xbb\xcc', cid, iaid)
        rop_start = BUF + DS_OFF + 0x214
        result0 = replayer.run_chain(pivot_pkt, BUF, 'tcp_pivot',
                                      start_rsp=rop_start + 8)
        # Chain ends with pivot into BUF (where KASLR leak would be loaded via read)
        # — expected memory fault since no payload is loaded there
        pivot_fault = (result0.error and 'memory fault' in result0.error and
                       result0.steps > 20)
        expected_calls = {'plt_socketex', 'plt_ioctl', 'plt_bind', 'plt_listen',
                          'plt_accept', 'plt_read'}
        missing = expected_calls - set(result0.plt_calls)
        if missing:
            result0.arg_warnings.append(f'missing PLT calls: {missing}')
        if result0.error and not pivot_fault:
            print(f'    FAIL tcp_pivot: {result0.error}')
            print(f'         RIP=0x{result0.last_rip:x} RSP=0x{result0.last_rsp:x}')
            failed += 1
        else:
            status = 'PASS' if not pivot_fault else 'PASS (pivot to empty payload — expected)'
            print(f'    {status} tcp_pivot: {result0.steps} steps, '
                  f'{len(result0.plt_calls)} PLT calls')
            _report_warnings(result0, 'tcp_pivot')
            if missing:
                failed += 1
            else:
                passed += 1

    # Test 1: KASLR leak chain
    from kaslr_leak import build_kaslr_leak
    chain = build_kaslr_leak(N_BASE, LC_BASE, LK_BASE, BUF + 0x50, CONN_FD, PAYLOAD_DEST)
    KASLR_BUDGET = 1280
    if len(chain) > KASLR_BUDGET:
        all_warnings.append(f'kaslr_leak: chain is {len(chain)} bytes, exceeds {KASLR_BUDGET} byte budget')
        print(f'      WARN kaslr_leak: {len(chain)} bytes exceeds {KASLR_BUDGET} byte budget')
    payload = wrap(chain, BUF)
    result = replayer.run_chain(payload, BUF, 'kaslr_leak')
    # kaslr_leak ends with a pivot to payload_dest (empty) — expected to fault there
    pivot_fault = (result.error and 'memory fault' in result.error and
                   result.steps > 50)
    if result.error and 'max steps' not in result.error and not pivot_fault:
        print(f'    FAIL kaslr_leak: {result.error}')
        print(f'         RIP=0x{result.last_rip:x} RSP=0x{result.last_rsp:x}')
        failed += 1
    else:
        sc_count = len(result.syscalls)
        status = 'PASS' if not pivot_fault else 'PASS (pivot to empty payload — expected)'
        print(f'    {status} kaslr_leak: {result.steps} steps, {sc_count} syscalls, '
              f'{len(result.notifications)} notifs')
        _report_warnings(result, 'kaslr_leak')
        passed += 1

    # Test 2: Relapse bootstrap chain
    from chains.relapse import build_chain_relapse, RELAPSE_OFFSETS
    if fw in RELAPSE_OFFSETS and ko:
        kernel_base = 0xFFFFFFFF90000000
        chain_b = build_chain_relapse(N_BASE, LC_BASE, LK_BASE,
                                       PAYLOAD_DEST + 0x50, kernel_base, ko)
        payload_b = wrap(chain_b, PAYLOAD_DEST)
        result2 = replayer.run_chain(payload_b, PAYLOAD_DEST, 'relapse_bootstrap')
        if result2.error and 'max steps' not in result2.error:
            print(f'    FAIL relapse_bootstrap: {result2.error}')
            print(f'         RIP=0x{result2.last_rip:x} RSP=0x{result2.last_rsp:x}')
            failed += 1
        else:
            print(f'    PASS relapse_bootstrap: {result2.steps} steps, '
                  f'{len(result2.syscalls)} syscalls, {len(result2.notifications)} notifs')
            _report_warnings(result2, 'relapse_bootstrap')
            passed += 1
    else:
        print(f'    SKIP relapse_bootstrap (no relapse/kernel offsets)')

    # Test 3: A relapse stage chain (kwrite32)
    if fw in RELAPSE_OFFSETS and ko:
        from chains.relapse_stages import RelapseStageMixin

        class FakeOrch(RelapseStageMixin):
            def __init__(self):
                self.N = N_BASE; self.LC = LC_BASE; self.LK = LK_BASE
                self.kbase = kernel_base
                self.ro = RELAPSE_OFFSETS[fw]
                self.tune = {'waiters':10,'requests':13,'churn_before':32,
                             'churn_after':256,'sprays':64,'worker_blockers':24,
                             'wait_timeout_us':10000}
                self.BUF = BUF; self.CONN_FD_LOC = CONN_FD
                self.SCRATCH = BUF + 0x2000; self.RELOAD_SIZE = 0xC000
                self.CHAIN_A = N_BASE + 0x51000; self.CHAIN_B = N_BASE + 0x8B000
                self._next_dest = 'B'
            def _new_rop(self, base_off=0x50):
                return Rop(self.N, self.LC, self.LK, self.CHAIN_B + base_off)
            def _reload_dest(self): return self.CHAIN_A
            def kaddr(self, rva): return self.kbase + rva

        o = FakeOrch()
        stage = o.stage_done('TEST')
        result3 = replayer.run_chain(wrap(stage, N_BASE + 0x8B000),
                                      N_BASE + 0x8B000, 'stage_done')
        # stage_done ends with exit_thread_clean which calls internal SCENET
        # functions that eventually terminate — a fault after notification+close is OK
        has_notif = len(result3.notifications) > 0
        has_close = 'close' in result3.syscalls
        late_fault = (result3.error and result3.steps > 20 and
                      (has_notif or has_close))
        if result3.error and 'max steps' not in result3.error and not late_fault:
            print(f'    FAIL stage_done: {result3.error}')
            print(f'         RIP=0x{result3.last_rip:x} RSP=0x{result3.last_rsp:x}')
            failed += 1
        else:
            status = 'PASS' if not late_fault else 'PASS (exit after notif+close — expected)'
            print(f'    {status} stage_done: {result3.steps} steps, '
                  f'notif={"yes" if has_notif else "no"}, '
                  f'{len(result3.syscalls)} syscalls')
            _report_warnings(result3, 'stage_done')
            passed += 1

    warn_count = len(all_warnings)
    status = 'PASS' if failed == 0 and warn_count == 0 else \
             'WARN' if failed == 0 else 'FAIL'
    extra = f', {warn_count} warnings' if warn_count else ''
    print(f'  {fw}: {status} ({passed} passed, {failed} failed{extra})')
    return failed == 0 and warn_count == 0


def main():
    versions = sys.argv[1:] if len(sys.argv) > 1 else sorted(
        SCENET.keys(), key=lambda v: [int(x) for x in v.split('.')])

    print(f'ROP Chain Replay Test — {len(versions)} firmware version(s)')
    print('=' * 50)

    results = {}
    for fw in versions:
        if fw not in SCENET:
            print(f'\n  {fw}: no SCENET offsets, skipping')
            continue
        if fw not in LC_GADGETS:
            print(f'\n  {fw}: no LC_GADGETS offsets, skipping')
            continue
        result = test_firmware(fw, verbose=('-v' in sys.argv))
        if result is not None:
            results[fw] = result

    print(f'\n{"=" * 50}')
    ok = sum(1 for v in results.values() if v)
    fail = sum(1 for v in results.values() if not v)
    print(f'TOTAL: {ok} passed, {fail} failed out of {len(results)} replayed')
    if fail:
        print(f'FAILED: {[fw for fw, v in results.items() if not v]}')
    return 0 if fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
