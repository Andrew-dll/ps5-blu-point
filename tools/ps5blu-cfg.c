// ps5blu-cfg.elf : tiny TCP file agent for PS5 (run via elfldr). Connects to 10.77.0.1:9999.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int sendall(int fd, const void *buf, size_t n){ const char*p=buf; while(n){ ssize_t w=send(fd,p,n,0); if(w<=0) return -1; p+=w; n-=w;} return 0; }
static int recvall(int fd, void *buf, size_t n){ char*p=buf; while(n){ ssize_t r=recv(fd,p,n,0); if(r<=0) return -1; p+=r; n-=r;} return 0; }
static int sendstr(int fd, const char*s){ return sendall(fd,s,strlen(s)); }

int main(void){
    int lfd=socket(AF_INET,SOCK_STREAM,0); if(lfd<0) return 1;
    int one=1; setsockopt(lfd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in a; memset(&a,0,sizeof(a)); a.sin_family=AF_INET; a.sin_port=htons(9998); a.sin_addr.s_addr=htonl(INADDR_ANY);
    if(bind(lfd,(struct sockaddr*)&a,sizeof(a))<0) return 2;
    listen(lfd,1);
    int fd=accept(lfd,0,0); if(fd<0) return 3;
    sendstr(fd,"HELLO ps5blu-cfg\n");
    char line[1024];
    while(1){
        size_t n=0; char c;
        while(n<sizeof(line)-1){ ssize_t r=recv(fd,&c,1,0); if(r<=0) goto out; if(c=='\n') break; line[n++]=c; }
        line[n]=0;
        if(!strncmp(line,"GET ",4)){
            const char *path=line+4; int f=open(path,O_RDONLY); if(f<0){ sendstr(fd,"ERR open\n"); continue; }
            struct stat st; fstat(f,&st); char hdr[128]; snprintf(hdr,sizeof(hdr),"OK %lld\n",(long long)st.st_size); sendstr(fd,hdr);
            char buf[4096]; ssize_t r; while((r=read(f,buf,sizeof(buf)))>0){ if(sendall(fd,buf,r)) break; } close(f);
        } else if(!strncmp(line,"PUT ",4)){
            char *sp=strchr(line+4,' '); if(!sp){ sendstr(fd,"ERR syntax\n"); continue; } *sp=0; long long len=atoll(sp+1);
            // read one padding newline already consumed as part of command line; next bytes are data
            const char *path=line+4; char tmp[512]; snprintf(tmp,sizeof(tmp),"%s.ps5blu.tmp",path);
            int f=open(tmp,O_WRONLY|O_CREAT|O_TRUNC,0644); if(f<0){ sendstr(fd,"ERR open\n"); char b[1024]; for(long long i=0;i<len;){ ssize_t r=recv(fd,b,len-i>1024?1024:len-i,0); if(r<=0) goto out; i+=r; } continue; }
            char buf[4096]; long long left=len; while(left>0){ size_t want=left>(long long)sizeof(buf)?sizeof(buf):(size_t)left; if(recvall(fd,buf,want)){ close(f); unlink(tmp); goto out; } if(write(f,buf,want)!= (ssize_t)want){ close(f); unlink(tmp); sendstr(fd,"ERR write\n"); continue; } left-=want; }
            close(f); rename(tmp,path); sendstr(fd,"DONE\n");
        } else if(!strncmp(line,"LS ",3)){
            DIR *d=opendir(line+3); if(!d){ sendstr(fd,"ERR opendir\n"); continue; } struct dirent *e; char buf[8192]; size_t off=0; struct stat st;
            while((e=readdir(d))){ char p[1024]; snprintf(p,sizeof(p),"%s/%s",line+3,e->d_name); if(stat(p,&st)==0){ int k=snprintf(buf+off,sizeof(buf)-off,"%s %lld %o\n",e->d_name,(long long)st.st_size,(unsigned)(st.st_mode&07777)); if(off+k>=sizeof(buf)-256) break; off+=k; } }
            closedir(d); char hdr[64]; snprintf(hdr,sizeof(hdr),"OK %zu\n",off); sendstr(fd,hdr); sendall(fd,buf,off);
        } else if(!strcmp(line,"EXIT")){ break; } else { sendstr(fd,"ERR cmd\n"); }
    }
out: close(fd); return 0;
}
