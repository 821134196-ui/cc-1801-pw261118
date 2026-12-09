/* lab_collect.c -- ground-truth collector for the lab-03 fork/pipe fixture.
 *
 * The fixture's terminal output is only "trial ended" in every mode; all
 * per-process detail is hidden behind publish_tick(), whose compiled body is a
 * single `ret`.  Just before it is called the process writes a 24-byte
 * `struct observation` (station,phase,local_id,epoch,action,sample) into the
 * global `current`.  We break on that `ret`, read `current`, and also trace
 * read/write/pipe2 syscalls, so we record (per process, in true program order)
 * BOTH the observation ticks AND the actual wire reads/writes.
 *
 * Usage: lab_collect ELF MODE|- OUT
 *   MODE '-' means run with no argument (fixture default == normal).
 *
 * Output: one pipe-delimited record per line, in arrival order:
 *   M|mode=..|orig=0x..|pub=0x..|cur=0x..
 *   D|<role>|chk=<k>|rfd=<n>|wfd=<n>              (pipe created by P)
 *   F|<role>|child=<pid>
 *   V|<role>|<lseq>|<kind>|<fields>               (per-process program order)
 *   X|<role>|<lseq>|code=<n>|sig=<n>
 * Role: P = root (fixture parent / station 1), C = forked child (station 2).
 * kind TAP fields: s=.. ph=.. id=.. ep=.. act=NAME smp=..
 * kind SYS fields: ch=<k> dir=<P->C|C->P> op=<R|W> val=..
 * Exit code of the collector is 0 on a complete trace, 3 on set-up failure.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/user.h>
#include <signal.h>
#include <fcntl.h>

#define PUBLISH 0x401590UL   /* publish_tick(): single `ret` (0xc3) */
#define CURRENT 0x404080UL   /* volatile struct observation current   */

static FILE *out;
static unsigned long g_opts;
static pid_t g_root = -1;
static unsigned long g_pub, g_cur;
static unsigned char g_orig;

/* pipe pairs: pipe2 returns (read_end, write_end).  Fixture creates two. */
static uint32_t pr_rfd[8], pr_wfd[8]; static int pr_n = 0;

/* per-process state, indexed by role slot (P=0, C=1) */
static int in_sys[2];
static int pend_fd[2], pend_dir[2];
static unsigned long pend_buf[2], pend_cnt[2];
static unsigned long lseq[2];

static int role_slot(pid_t p){ return (p==g_root)?0:1; }
static const char *role_name(pid_t p){ return (p==g_root)?"P":"C"; }

static unsigned long peek(pid_t p, unsigned long a){
  errno=0; return (unsigned long)ptrace(PTRACE_PEEKDATA,p,(void*)a,0);
}
static void poke(pid_t p, unsigned long a, unsigned long v){ ptrace(PTRACE_POKEDATA,p,(void*)a,(void*)v); }
static void arm(pid_t p){ poke(p,g_pub,(peek(p,g_pub)&~0xffUL)|0xccUL); }
static void disarm(pid_t p){ poke(p,g_pub,(peek(p,g_pub)&~0xffUL)|(unsigned long)g_orig); }
static uint32_t rd32(pid_t p, unsigned long a){ return (uint32_t)(peek(p,a)&0xffffffffUL); }

static const char *act_name(unsigned a){
  switch(a){case 1:return "READ"; case 2:return "CONFIRM"; case 3:return "RECONNECT";
    case 4:return "RESET"; case 5:return "SWITCH"; case 6:return "WITHDRAW";
    case 7:return "LATE";  case 8:return "FAIL";   case 9:return "END";
    default:return "OTHER";}
}

static void emit_sys(pid_t pid, int fd, int is_write, uint32_t val){
  const char *role=role_name(pid);
  int ch=0; const char *dir="?";
  for(int k=0;k<pr_n;k++){
    if(is_write && pr_wfd[k]==(uint32_t)fd){ ch=k+1; dir=(pid==g_root)?"P->C":"C->P"; }
    if(!is_write && pr_rfd[k]==(uint32_t)fd){ ch=k+1; dir=(pid==g_root)?"C->P":"P->C"; }
  }
  int s=role_slot(pid);
  fprintf(out,"V|%s|%lu|SYS|ch=%d dir=%s op=%c val=%u\n",
          role, ++lseq[s], ch, dir, is_write?'W':'R', val);
  fflush(out);
}

int main(int argc, char **argv){
  if(argc!=4){ fprintf(stderr,"usage: %s ELF MODE|- OUT\n",argv[0]); return 3; }
  const char *elf=argv[1], *mode=argv[2];
  out=fopen(argv[3],"w");
  if(!out){ perror(argv[3]); return 3; }

  /* resolve PUBLISH/CURRENT from the fixture's own debug symbols if possible:
     they are fixed (non-PIE EXEC), so defaults are correct; verify opcode. */
  g_pub=PUBLISH; g_cur=CURRENT;

  int noarg = !strcmp(mode,"-");

  /* capture the fixture's own terminal output for this run */
  char termpath[4096];
  snprintf(termpath,sizeof termpath,"%s.term",argv[3]);

  pid_t child=fork();
  if(child==0){
    int tfd=open(termpath,O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(tfd>=0){ dup2(tfd,1); dup2(tfd,2); close(tfd); }
    ptrace(PTRACE_TRACEME,0,0,0);
    if(noarg) execl(elf,elf,(char*)0);
    else      execl(elf,elf,mode,(char*)0);
    _exit(127);
  }
  g_root=child;
  int st; waitpid(child,&st,__WALL);
  g_opts=PTRACE_O_TRACEFORK|PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXIT|PTRACE_O_TRACESYSGOOD;
  ptrace(PTRACE_SETOPTIONS,child,0,(void*)g_opts);

  g_orig=(unsigned char)(peek(child,g_pub)&0xff);
  if(g_orig!=0xc3){
    fprintf(stderr,"lab_collect: expected 0xc3 at 0x%lx, found 0x%02x (incompatible binary)\n",
            (unsigned long)g_pub,g_orig);
    return 3;
  }
  fprintf(out,"M|mode=%s|orig=0x%02x|pub=0x%lx|cur=0x%lx\n",
          noarg?"(none)":mode,g_orig,(unsigned long)g_pub,(unsigned long)g_cur);

  arm(child);
  ptrace(PTRACE_SYSCALL,child,0,0);

  for(;;){
    pid_t pid=waitpid(-1,&st,__WALL);
    if(pid<=0){ if(errno==ECHILD) break; continue; }
    if(WIFEXITED(st)||WIFSIGNALED(st)){
      int s=role_slot(pid);
      fprintf(out,"X|%s|%lu|code=%d|sig=%d\n",role_name(pid),++lseq[s],
              WIFEXITED(st)?WEXITSTATUS(st):-1, WIFSIGNALED(st)?WTERMSIG(st):0);
      fflush(out);
      if(pid==g_root) break;
      continue;
    }
    if(!WIFSTOPPED(st)) continue;
    int ev=st>>16;
    if(ev){
      if(ev==PTRACE_EVENT_FORK||ev==PTRACE_EVENT_CLONE||ev==PTRACE_EVENT_VFORK){
        unsigned long np=0; ptrace(PTRACE_GETEVENTMSG,pid,0,&np);
        int cst; waitpid((pid_t)np,&cst,__WALL);
        ptrace(PTRACE_SETOPTIONS,(pid_t)np,0,(void*)g_opts);
        in_sys[role_slot((pid_t)np)]=0;
        arm((pid_t)np);
        fprintf(out,"F|%s|child=%d\n",role_name(pid),(int)np); fflush(out);
        ptrace(PTRACE_SYSCALL,(pid_t)np,0,0);
      }
      ptrace(PTRACE_SYSCALL,pid,0,0);
      continue;
    }
    int sig=WSTOPSIG(st);
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS,pid,0,&r);

    if(sig==(SIGTRAP|0x80)){
      int s=role_slot(pid); long nr=(long)r.orig_rax;
      if(!in_sys[s]){
        in_sys[s]=1;
        if(nr==22||nr==293){ pend_buf[s]=r.rdi; }          /* pipe / pipe2 ptr */
        else if(nr==0||nr==1){
          pend_fd[s]=(int)r.rdi; pend_buf[s]=r.rsi; pend_cnt[s]=r.rdx;
          pend_dir[s]=(nr==1)?1:0;
        }
      } else {
        in_sys[s]=0; long ret=(long)r.rax;
        if((nr==22||nr==293) && ret==0){
          uint32_t rfd=rd32(pid,pend_buf[s]), wfd=rd32(pid,pend_buf[s]+4);
          if(pr_n<8){ pr_rfd[pr_n]=rfd; pr_wfd[pr_n]=wfd; pr_n++; }
          fprintf(out,"D|%s|chk=%d|rfd=%u|wfd=%u\n",role_name(pid),pr_n,rfd,wfd);
          fflush(out);
        } else if((nr==0||nr==1) && pend_cnt[s]==4 && ret==4){
          uint32_t val=rd32(pid,pend_buf[s]);
          emit_sys(pid,pend_fd[s],pend_dir[s],val);
        }
      }
      ptrace(PTRACE_SYSCALL,pid,0,0);
      continue;
    }
    if(sig==SIGTRAP && r.rip==g_pub+1){
      unsigned long w0=peek(pid,g_cur), w1=peek(pid,g_cur+8), w2=peek(pid,g_cur+16);
      unsigned station=(unsigned)(w0&0xffffffff), phase=(unsigned)(w0>>32);
      unsigned id=(unsigned)(w1&0xffffffff), ep=(unsigned)(w1>>32);
      unsigned act=(unsigned)(w2&0xffffffff), smp=(unsigned)(w2>>32);
      int s=role_slot(pid);
      fprintf(out,"V|%s|%lu|TAP|s=%u ph=%u id=%u ep=%u act=%s smp=%u\n",
              role_name(pid),++lseq[s],station,phase,id,ep,act_name(act),smp);
      fflush(out);
      disarm(pid);
      r.rip=g_pub; ptrace(PTRACE_SETREGS,pid,0,&r);
      ptrace(PTRACE_SINGLESTEP,pid,0,0);
      int s2; waitpid(pid,&s2,__WALL);
      arm(pid);
      ptrace(PTRACE_SYSCALL,pid,0,0);
      continue;
    }
    ptrace(PTRACE_SYSCALL,pid,0,(void*)(long)(sig==SIGSTOP?0:sig));
  }
  fclose(out);
  return 0;
}
