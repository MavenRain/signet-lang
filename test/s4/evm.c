/* Offline measurements. Require a complete reply, gas and both exits.
   Generate code once per suite and operation. Change calldata only. */
#include "compare.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char runtime[128], data[128];
static unsigned checks;

static void write_hex(const char *path, const Octet *b, unsigned n) {
  FILE *f = fopen(path,"w");
  unsigned i;
  assert(f);
  for (i = 0; i < n; ++i) assert(fprintf(f,"%02x",(unsigned)b[i]) == 2);
  assert(!fclose(f));
}

static unsigned execute(const Octet *input, unsigned n, unsigned status, const Output *digest) {
  char reply[134] = "0x", line[512];
  int result,ok = 0,guard = 0;
  unsigned i,gas = 0;
  pid_t child;
  FILE *f = tmpfile();
  assert(f && status <= 2);
  memset(reply+2,'0',64);
  reply[65] = (char)('0'+status);
  if (digest)
    for (i = 0; i < 32; ++i) snprintf(reply+66+2*i,3,"%02x",(unsigned)digest->b[i]);
  strcat(reply,"\n");
  write_hex(data,input,n);
  child = fork();
  assert(child >= 0);
  if (!child) {
    if (dup2(fileno(f),1) < 0 || dup2(fileno(f),2) < 0) _exit(126);
    execlp("python3","python3","-P","probe/guard.py","--rss-mb","3600","--timeout","60",
           "--","evm","run","--statdump","--gas","1000000","--codefile",runtime,
           "--inputfile",data,(char *)NULL);
    _exit(127);
  }
  assert(waitpid(child,&result,0) == child);
  rewind(f);
  while (fgets(line,sizeof line,f)) {
    if (!strncmp(line,"0x",2)) {
      if (strcmp(line,reply)) fprintf(stderr,"expected %sgot %s",reply,line);
      assert(!strcmp(line,reply));
      ++ok;
    } else if (!strncmp(line,"EVM gas used:",13)) {
      char end;
      assert(!gas && sscanf(line,"EVM gas used: %u%c",&gas,&end) == 2 && end == '\n');
    } else if (strstr(line,"\"verdict\"")) {
      if (!strstr(line,"\"verdict\": \"exit\", \"exit\": 0,")) fputs(line,stderr);
      assert(strstr(line,"\"verdict\": \"exit\", \"exit\": 0,"));
      ++guard;
      printf("S4 EVM child %u %s",checks+1,line);
    } else if (!strstr(line,"execution time:") && !strstr(line,"allocations:") &&
               !strstr(line,"allocated bytes:") && strcmp(line,"\n")) {
      fputs(line,stderr);
      assert(0);
    }
  }
  assert(!ferror(f) && !fclose(f));
  assert(WIFEXITED(result) && WEXITSTATUS(result) == 0);
  assert(ok == 1 && guard == 1 && gas && gas < 1000000);
  ++checks;
  return gas;
}

static unsigned code(unsigned suite, int path) {
  Octet bytecode[24576];
  unsigned n = compile_trial(bytecode,sizeof bytecode,suite,path);
  assert(n && n <= sizeof bytecode);
  write_hex(runtime,bytecode,n);
  return n;
}

static void compare(const Parameters *p, unsigned suite) {
  static const unsigned sizes[][2] = {{102,177},{9589,10055},{6635,7101}};
  static const unsigned charges[][2] = {{269,347},{590609,591227},{126599,127217}};
  Sample sample = sample_path(p,suite);
  Input message = message_frame(suite);
  Output digest = reference_hash(p,message), empty = {{0}};
  Octet input[129] = {0};
  unsigned size,gas,bad,extra,i;
  memcpy(input,message.b+8,128);
  size = code(suite,0);
  gas = execute(input,128,1,&digest);
  assert(gas == charges[suite-1][0] && size == sizes[suite-1][0]);
  input[127] ^= 1;
  message.b[135] ^= 1;
  digest = reference_hash(p,message);
  assert(gas == execute(input,128,1,&digest));
  bad = execute(input,127,2,&empty);
  extra = execute(input,129,2,&empty);
  assert(bad == extra && bad == 58 && bad < gas);
  printf("S4 EVM %u message bytes %u gas %u length refusal %u\n",suite,size,gas,bad);
  memcpy(input,sample.item.b,32);
  memcpy(input+32,sample.sibling.b,32);
  memcpy(input+64,sample.root.b,32);
  size = code(suite,1);
  gas = execute(input,96,1,NULL);
  assert(gas == charges[suite-1][1] && size == sizes[suite-1][1]);
  for (i = 0; i < 96; i += 32) {
    input[i+31] ^= 1;
    assert(execute(input,96,0,NULL) == gas);
    input[i+31] ^= 1;
  }
  bad = execute(input,95,2,NULL);
  extra = execute(input,97,2,NULL);
  assert(bad == extra && bad == 55 && bad < gas);
  printf("S4 EVM %u path bytes %u gas %u length refusal %u\n",suite,size,gas,bad);
  for (i = 0; i < 96; i += 8) {
    Octet changed[96];
    unsigned cost;
    memcpy(changed,input,96);
    memset(changed+i,255,8);
    cost = execute(changed,96,suite == 1 ? 0 : 2,NULL);
    assert(suite == 1 ? cost == gas : (cost > bad && cost < gas));
    if (suite != 1) assert(cost == 89+34*(i/8));
    if (i == 0 || i == 88) printf("S4 EVM %u all-ones lane %u gas %u\n",suite,i/8,cost);
  }
}

int main(void) {
  Parameters p;
  unsigned i;
  char dir[] = "build/evm-XXXXXX";
  assert(mkdtemp(dir));
  snprintf(runtime,sizeof runtime,"%s/code.hex",dir);
  snprintf(data,sizeof data,"%s/input.hex",dir);
  reference_init(&p);
  for (i = 1; i <= 3; ++i) compare(&p,i);
  assert(checks == 66);
  assert(!unlink(runtime) && !unlink(data) && !rmdir(dir));
  puts("S4 EVM: 66 exact replies, gas checks and child exits passed");
  return 0;
}
