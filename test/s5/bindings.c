#include "play.h"
#include "protocol/use.h"
#include "../s4/reference.h"

static Parameters parameters;
static uint8_t answers[64*32];
static unsigned count,perms;

/* Give the integer bytes, tag numbers and field order independently.
   Never print a preimage, response, certificate or private draw. */
#define N(x) ((Part){(const Octet[]){(Octet)((x)>>24),(Octet)((x)>>16), \
                            (Octet)((x)>>8),(Octet)(x)},4})
#define D(x) ((Part){(x).b,32})
#define B(x,n) ((Part){(x),(n)})
#define REF(tag,...) reference((tag),sizeof((Part[]){__VA_ARGS__})/sizeof(Part),(Part[]){__VA_ARGS__})

static S4Digest reference(unsigned tag, unsigned n, Part *parts) {
  Input frame = reference_frame(3,tag,n,parts);
  Output digest = reference_hash(&parameters,frame);
  S4Digest got,ignored;
  Slice wire = {frame.b,frame.n};
  unsigned i,at;
  assert(s5_frame(tag,wire,&got) && !memcmp(got.b,digest.b,32));
  assert(!s5_frame(tag+1,wire,&ignored));
  assert(!s5_frame(tag,(Slice){frame.b,frame.n+1},&ignored));
  for (i = 0; i < frame.n; ++i) assert(!s5_frame(tag,(Slice){frame.b,i},&ignored));
  for (i = 0; i < 4; ++i) {
    frame.b[i] ^= 128;
    assert(!s5_frame(tag,wire,&ignored));
    frame.b[i] ^= 128;
  }
  for (i = 0,at = 4; i < n; ++i) {
    frame.b[at] ^= 128;
    assert(!s5_frame(tag,wire,&ignored));
    frame.b[at] ^= 128;
    at += 4+parts[i].n;
  }
  assert(at == frame.n && count < 64);
  memcpy(answers+32*count++,digest.b,32);
  perms += 1+frame.n/56;
  return got;
}

static void malformed(unsigned tag, unsigned n, Part *parts) {
  S4Digest out;
  Input frame = reference_frame(3,tag,n,parts);
  assert(!s5_frame(tag,(Slice){frame.b,frame.n},&out));
}

static void shape_cases(void) {
  S4Digest d = {{0}}, nz = {{0}};
  uint8_t zero_mask[1] = {0}, chunk[47] = {0};
  nz.b[31] = 1;
  malformed(28,6,(Part[]){N(5),N(7),N(9),N(3),N(0),D(d)});
  malformed(28,6,(Part[]){N(5),N(7),N(9),N(3),N(4),D(d)});
  malformed(30,6,(Part[]){D(d),N(0),N(0),N(12),N(4),N(2)});
  malformed(27,6,(Part[]){D(d),N(1),N(11),N(12),N(4),N(2)});
  malformed(14,8,(Part[]){D(d),D(d),N(0),D(d),D(d),D(d),N(1),D(d)});
  malformed(32,6,(Part[]){D(d),D(d),N(1),D(d),D(d),D(d)});
  malformed(14,8,(Part[]){D(d),D(d),N(1),D(d),D(d),D(d),N(0),D(d)});
  malformed(23,10,(Part[]){D(d),D(d),D(d),N(2),N(3),N(1),N(2),N(0),D(d),D(d)});
  malformed(13,2,(Part[]){D(d),N(1)});
  malformed(35,3,(Part[]){N(513),N(1),D(d)});
  malformed(11,3,(Part[]){D(d),N(2),D(d)});
  malformed(33,7,(Part[]){D(d),N(1),N(0),B(zero_mask,1),N(0),B(zero_mask,0),D(nz)});
  malformed(33,7,(Part[]){D(d),N(2),N(1),B(zero_mask,1),N(0),B(zero_mask,0),D(d)});
  malformed(34,2,(Part[]){N(12),B(chunk,47)});
  malformed(34,2,(Part[]){N(13),B(chunk,1)});
  malformed(16,13,(Part[]){D(d),D(d),D(d),N(40),N(1),N(0),D(d),D(d),N(0),N(1),N(257),N(0),D(nz)});
  malformed(16,13,(Part[]){D(d),D(d),D(d),N(40),N(1),N(0),D(d),D(d),N(0),N(1),N(256),N(0),D(d)});
  malformed(16,13,(Part[]){D(d),D(d),D(d),N(40),N(1),N(0),D(d),D(d),N(0),N(1),N(273),N(1),D(d)});
  malformed(16,13,(Part[]){D(d),D(d),D(d),N(42),N(1),N(0),D(d),D(d),N(0),N(1),N(257),N(0),D(d)});
  malformed(16,13,(Part[]){D(d),D(d),D(d),N(42),N(1),N(0),D(d),D(d),N(0),N(1),N(305),N(1),D(d)});
}

static void fingerprint(unsigned mode) {
  uint8_t parent[128];
  unsigned i,n = 0;
  for (i = 0; i < count; i += 16) {
    unsigned members = count-i > 16 ? 16 : count-i;
    Part group = {answers+32*i,32*members};
    Output hash = reference_hash(&parameters,reference_frame(3,20,1,&group));
    memcpy(parent+n,hash.b,32);
    n += 32;
  }
  printf("%s %u %u ",mode ? "chain" : "offline",count,perms);
  reference_print(reference_hash(&parameters,reference_frame(3,20,1,&(Part){parent,n})));
}

static void proposal(Play *a, S4Digest site, S4Digest id, S4Digest root, S4Digest record,
                     S4Digest commitment, Part mask) {
  S5Proposal plan;
  S5Reply r;
  S4Digest frame,event,st;
  uint8_t bytes[6190],bits[32*13];
  unsigned len,i,n = 0;
  choose(a,42);
  len = s5_pack_command(&a->command,bytes,sizeof bytes);
  assert(len && s5_wire(&a->e.p,a->phase+1,&a->host,(Slice){bytes,len},&a->witness,&r) == S5_OK);
  assert(s5_proposal(&a->phase[1].digest,&a->host,(Slice){bytes,len},&r,&plan));
  for (i = 0; i < len; i += 512) {
    unsigned take = len-i < 512 ? len-i : 512;
    S4Digest part = REF(34,N(n),B(bytes+i,take));
    memcpy(bits+32*n++,part.b,32);
  }
  frame = REF(35,N(len),N(n),B(bits,32*n));
  assert(same_digest(frame,plan.call));
  event = REF(36,N(7),N(101),D(root),N(2),mask,D(commitment),D(record));
  st = REF(16,D(site),D(id),D(a->phase[1].digest),N(42),N(7),N(9),D(frame),
           D(a->phase[2].digest),N(0),N(1),N(273),N(1),D(event));
  assert(same_digest(st,plan.statement));
}

static void profile(unsigned mode) {
  Play a;
  S5Possession reg;
  S5Uses pool = {0};
  S4Digest id,site,req,issue,abort_id,d,root,commitment,evidence,combined,record,
    checkpoint,slot;
  uint8_t digests[64],low = 3;
  Part mask = {&low,1};
  unsigned i,chain = mode ? 11 : 0;
  count = perms = 0;
  play(&a,mode);
  root = a.e.p.root;
  commitment = a.e.terms.commitment;
  id = REF(28,N(5),N(7),N(9),N(3),N(2),D(root));
  assert(same_digest(id,a.e.p.id));
  reg.statement = REF(24,D(id),N(5),N(0),D(a.e.p.keys[0]),D(root));
  reg.binding = REF(29,B(a.e.bytes[0],32),D(reg.statement));
  assert(s5_possession(&a.e.p,5,0,a.e.members[0].witness,&reg));
  site = REF(mode ? 30 : 27,D(a.e.site.program),N(mode),N(chain),N(12),N(4),N(2));
  assert(s5_instance(&a.e.site,&d) && same_digest(site,d));
  req = REF(7,D(a.e.site.program),N(mode),N(chain),N(12),N(4),N(2),D(site),D(id),D(root),
            N(3),N(2),N(7),N(101),N(10),D(commitment),N(31));
  assert(same_digest(req,a.e.request.binding));
  issue = REF(25,D(req),D(site),D(id),N(7),D(commitment));
  assert(same_digest(issue,a.e.issue));
  abort_id = REF(26,D(req),D(site),N(7),N(101),N(31));
  assert(s5_abort_digest(&a.e.request,&d) && same_digest(abort_id,d));
  for (i = 0; i < 2; ++i) {
    S5Share *s = &a.command.batch.parts[i];
    S4Digest key = a.e.p.keys[i],response,challenge,receipt;
    Part path = {s->path,s->length};
    response = REF(8,B(a.e.bytes[i],32),D(req),N(i));
    assert(same_digest(s->response,response));
    challenge = REF(9,D(req),D(site),D(id),D(root),N(3),N(2),N(7),N(101),N(10),N(31),
                    D(commitment),D(issue),N(i),D(key),D(response),path);
    assert(same_digest(s->challenge,challenge));
    receipt = REF(31,D(req),N(i),D(key),D(response),D(challenge),D(issue),path);
    assert(same_digest(a.command.cert.receipts[i],receipt));
    memcpy(digests+32*i,receipt.b,32);
  }
  evidence = REF(11,D(req),N(2),B(digests,64));
  combined = REF(10,D(req),D(root),N(3),N(2),N(2),mask,D(commitment),D(evidence));
  record = REF(12,D(req),D(root),N(2),mask,D(commitment),D(evidence));
  assert(same_digest(evidence,a.command.cert.evidence));
  assert(same_digest(combined,a.command.cert.combined));
  assert(same_digest(record,a.command.cert.record));
  checkpoint = REF(13,D(site),N(0));
  assert(same_digest(checkpoint,a.phase[0].checkpoint));
  d = REF(23,D(site),D(id),D(root),N(3),N(2),N(0),N(0),N(0),D(checkpoint),B(digests,0));
  assert(same_digest(d,a.phase[0].digest));
  slot = REF(33,D(req),N(2),N(1),mask,N(2),B(digests,64),D(record));
  d = REF(23,D(site),D(id),D(root),N(3),N(2),N(1),N(0),N(1),D(a.phase[2].checkpoint),D(slot));
  assert(same_digest(d,a.phase[2].digest));
  choose(&a,47);
  if (mode) d = REF(14,D(site),D(id),N(1),D(a.expected.message),D(a.expected.audience),
                    D(a.expected.challenge),N(1),D(a.phase[2].checkpoint));
  else d = REF(32,D(site),D(id),N(0),D(a.expected.message),D(a.expected.audience),
               D(a.expected.challenge));
  assert(same_digest(d,a.command.claim));
  proposal(&a,site,id,root,record,commitment,mask);
  d = REF(37,B(a.e.opening.coins,32));
  assert(s5_take(&pool,NULL,NULL,(Slice){a.e.opening.coins,32}) == S5_ATTEMPTED);
  assert(same_digest(d,pool.draws[0]));
  fingerprint(mode);
}

int main(void) {
  reference_init(&parameters);
  shape_cases();
  profile(0);
  profile(1);
  return 0;
}
