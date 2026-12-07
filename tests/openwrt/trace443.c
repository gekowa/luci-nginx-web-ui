//go:build ignore

/* x86/64 disposable-guest recorder. Observe sockaddr family and port only;
 * no argv, environment, payload, keys or process memory dumps in the output.
 * Usage: trace443 READY PID ...; descendants/threads are followed by ptrace. */
#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <linux/ptrace.h>
#include <linux/mount.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void fail(const char *s) { perror(s); exit(1); }
static void write_line(int dir,const char *name,const char *value) {
    int fd=openat(dir,name,O_CREAT|O_EXCL|O_WRONLY,0600);
    if(fd<0 || dprintf(fd,"%s\n",value)<0 || close(fd)<0) fail(name);
}
static void publish_fixture(const char *dir,const char *journal) {
    /* Hold the actual new mount, not a public pathname or a reusable label.
     * Until move_mount, interruption just drops the detached mount's last fd. */
    int target=open(dir,O_PATH|O_DIRECTORY|O_NOFOLLOW);
    int log=open(journal,O_DIRECTORY|O_NOFOLLOW|O_RDONLY);
    if(target<0 || log<0) fail("open fixture directories");
    int fs=syscall(SYS_fsopen,"tmpfs",FSOPEN_CLOEXEC);
    if(fs<0 || syscall(SYS_fsconfig,fs,FSCONFIG_SET_STRING,"source",journal,0)<0 ||
       syscall(SYS_fsconfig,fs,FSCONFIG_SET_STRING,"mode","0700",0)<0 ||
       syscall(SYS_fsconfig,fs,FSCONFIG_CMD_CREATE,NULL,NULL,0)<0) fail("create fixture tmpfs");
    int mountfd=syscall(SYS_fsmount,fs,FSMOUNT_CLOEXEC,MOUNT_ATTR_NODEV|MOUNT_ATTR_NOSUID);
    struct statx st;
    if(mountfd<0 || statx(mountfd,"",AT_EMPTY_PATH,STATX_MNT_ID,&st)<0) fail("identify fixture tmpfs");
    if(!(st.stx_mask&STATX_MNT_ID)) { fputs("missing kernel mount ID\n",stderr); exit(1); }
    char id[32]; snprintf(id,sizeof(id),"%llu",(unsigned long long)st.stx_mnt_id);
    write_line(log,"mount-id.new",id);
    if(renameat(log,"mount-id.new",log,"mount-id")<0) fail("journal fixture mount");
    write_line(mountfd,".traffic-owner",journal);

    /* Never replace a raced-in directory. Attach to the directory we held
     * before publishing, not a subsequently resolved public pathname. */
    if(renameat2(AT_FDCWD,dir,AT_FDCWD,"/etc/nginx-webui",RENAME_NOREPLACE)<0) fail("publish fixture directory");
    if(syscall(SYS_move_mount,mountfd,"",target,"",MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH)<0) fail("attach fixture tmpfs");
}
static void attach(int pid) {
    char dir[64]; snprintf(dir,sizeof(dir),"/proc/%d/task",pid);
    DIR *d=opendir(dir); if(!d) fail(dir);
    struct dirent *e;
    while((e=readdir(d))) {
        int tid=atoi(e->d_name); if(!tid) continue;
        if(ptrace(PTRACE_SEIZE,tid,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE)<0 || ptrace(PTRACE_INTERRUPT,tid,0,0)<0) fail("attach");
    }
    closedir(d);
}
int main(int argc,char **argv) {
    if(argc==4 && !strcmp(argv[1],"--publish-fixture")) {
        publish_fixture(argv[2],argv[3]);
        return 0;
    }
    if(argc<3) return 2;
    for(int i=2;i<argc;i++) attach(atoi(argv[i]));
    int fd=open(argv[1],O_CREAT|O_EXCL|O_WRONLY,0600); if(fd<0) fail("ready"); close(fd);
    for(;;) {
        int st; pid_t pid=waitpid(-1,&st,__WALL); if(pid<0) { if(errno==EINTR) continue; fail("waitpid"); }
        if(!WIFSTOPPED(st)) continue;
        int sig=WSTOPSIG(st), event=(unsigned int)st>>16;
        if(sig==(SIGTRAP|0x80)) {
            struct ptrace_syscall_info info;
            if(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)<0) {
                if(errno==ESRCH) continue; /* thread exited during a sibling's exec */
                fail("syscall-info");
            }
            if(info.op==PTRACE_SYSCALL_INFO_ENTRY && (info.entry.nr==SYS_bind || info.entry.nr==SYS_connect) && info.entry.args[1] && info.entry.args[2]>=4) {
                errno=0; long word=ptrace(PTRACE_PEEKDATA,pid,(void *)info.entry.args[1],0);
                if(word==-1 && errno) { if(errno!=ESRCH) fail("sockaddr"); }
                else { unsigned short family,wire; memcpy(&family,&word,2); memcpy(&wire,(char *)&word+2,2);
                    unsigned short port=ntohs(wire);
                    if((family==AF_INET || family==AF_INET6) && (port==443 || port==28188)) {
                        char path[64],exe[256]; snprintf(path,sizeof(path),"/proc/%d/exe",pid);
                        ssize_t n=readlink(path,exe,sizeof(exe)-1); if(n<0) fail("exe"); exe[n]=0;
                        printf("%s %d %s %u\n",info.entry.nr==SYS_bind?"bind":"connect",pid,exe,port); fflush(stdout);
                    }
                }
            }
            sig=0;
        } else if(event || sig==SIGTRAP) sig=0;
        if(ptrace(PTRACE_SYSCALL,pid,0,sig)<0 && errno!=ESRCH) fail("continue");
    }
}
