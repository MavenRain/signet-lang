#include "proof/internal.h"

/* Prefix-free chaining inside the existing CHANNEL frame. */
S4Digest s8_hash(unsigned domain,unsigned layer,unsigned index,const uint8_t *p,size_t n) {
  uint8_t b[512]={ 'S','8',1,3 };
  S4Digest d={{0}};
  unsigned at=0;
  s4_u32(b+4,domain); s4_u32(b+8,layer); s4_u32(b+12,index);
  s4_u32(b+16,(uint32_t)n);
  do {
    size_t take=n>456?456:n;
    Slice s={b,56+take};
    s4_u32(b+20,at++);
    memcpy(b+24,d.b,32);
    if(take) memcpy(b+56,p,take);
    s4_hash(H_CHANNEL,1,&s,&d);
    p+=take;
    n-=take;
  } while(n);
  return d;
}
S4Digest s8_node(unsigned layer,unsigned i,S4Digest x,S4Digest y) {
  uint8_t b[64];
  memcpy(b,x.b,32); memcpy(b+32,y.b,32);
  return s8_hash(H_NODE,layer,i,b,64);
}

static unsigned encode_state(uint8_t *p,const S8State *s) {
  unsigned i;
  s4_u32(p,s->used); s4_u32(p+4,s->reserved); s4_u32(p+8,s->count);
  for(i=0;i<S5_SLOTS;i++) {
    s4_u32(p+12+i*12,s->phase[i]);
    s4_u32(p+16+i*12,s->mask[i]);
    s4_u32(p+20+i*12,s->position[i]);
  }
  return 12+12*S5_SLOTS;
}
int s8_start(Transcript *t,const S8Claim *c) {
  uint8_t b[336];
  unsigned i,n=168;
  if(!c || (!execution(c->role) && c->role!=H_ISSUE && c->role!=H_SHARE &&
            c->role!=H_PRESENT && c->role!=H_OFFLINE_PRESENT) ||
     c->index>=S4_LEAVES || (c->role==H_ISSUE && (c->index ||
        !same_digest(c->response,((S4Digest){{0}})))) ||
     !s4_canonical(DIGEST(c->manifest)) || !s4_canonical(DIGEST(c->statement)) ||
     !s4_canonical(DIGEST(c->binding)) || !s4_canonical(DIGEST(c->target)) ||
     !s4_canonical(DIGEST(c->response))) return 0;
  if(execution(c->role)) {
    S4Digest d;
    if(c->length!=(c->role==H_ACTUAL?312u:c->role==H_RUN?248u:276u) ||
       !s5_frame(c->role,(Slice){c->frame,c->length},&d) || !same_digest(d,c->statement)
       || c->frame[c->length]!=1) return 0;
    for(i=c->length+1;i<sizeof c->frame;i++) if(c->frame[i]) return 0;
  }
  s4_u32(b,c->role); s4_u32(b+4,c->index);
  memcpy(b+8,c->manifest.b,32); memcpy(b+40,c->statement.b,32);
  memcpy(b+72,c->binding.b,32); memcpy(b+104,c->target.b,32);
  memcpy(b+136,c->response.b,32);
  if(c->role==H_PRESENT || c->role==H_OFFLINE_PRESENT) {
    if(!c->count || c->count>S5_LEAVES) return 0;
    s4_u32(b+n,c->count); n+=4;
    for(i=0;i<S5_LEAVES;i++,n+=32) {
      if(!s4_canonical(DIGEST(c->commitments[i]))) return 0;
      memcpy(b+n,c->commitments[i].b,32);
    }
  }
  if(execution(c->role)) {
    const S8Step *s=&c->step;
    n+=encode_state(b+n,&s->before);
    n+=encode_state(b+n,&s->after);
    s4_u32(b+n,s->op); s4_u32(b+n+4,s->code); s4_u32(b+n+8,s->selected);
    s4_u32(b+n+12,s->writes); s4_u32(b+n+16,s->events); s4_u32(b+n+20,s->index);
    n+=24;
  }
  t->channel=s8_hash(H_CHANNEL,0,0,b,n);
  t->cols=columns(c);
  return 1;
}
static Ext draw(S4Digest seed,unsigned round,unsigned i) {
  S4Digest d=s8_hash(H_FRI,round,i,seed.b,32);
  Ext x;
  unsigned j;
  for(j=0;j<3;j++) x.a[j]=gold_decode(d.b+8*j,8).value;
  return x;
}
int s8_absorb(Transcript *t,unsigned round,const uint8_t *p,size_t n) {
  S4Digest d=s8_hash(H_TRACE,round,0,p,n);
  uint8_t b[64];
  Ext x;
  memcpy(b,t->channel.b,32); memcpy(b+32,d.b,32);
  t->channel=s8_hash(H_CHANNEL,round,1,b,64);
  x=draw(t->channel,round,0);
  if(round==1) t->alpha=x;
  else if(round==2) {
    if(!x.a[1] && !x.a[2]) return 0;
    t->z=x;
  } else if(round==3) {
    t->rho=x;
    if(!x.a[1] && !x.a[2]) return 0;
    t->beta=draw(t->channel,round,1);
  } else if(round>=4 && round<4+LAYERS) t->fold[round-4]=x;
  return 1;
}
int s8_indices(Transcript *t) {
  unsigned i,j,k;
  for(i=0;i<S8_QUERIES;i++) {
    for(j=0;j<64;j++) {
      Ext d=draw(t->channel,9,i*64+j);
      unsigned index=(unsigned)(d.a[0]%N);
      if(d.a[0]==GOLD_P-1) continue;
      for(k=0;k<i;k++) if(t->queries[k]==index) break;
      if(k==i) { t->queries[i]=index; break; }
    }
    if(j==64) return 0;
  }
  return 1;
}

size_t s8_query_start(const S8Claim *c) {
  return 100+24*(columns(c)+3*PARTS)+32*LAYERS+24*(LAST+1);
}
size_t s8_size(const S8Claim *c) {
  /* Trace and quotient paths plus a paired leaf at each fold. */
  unsigned stride=4+8*(columns(c)+3*PARTS)+20*32+LAYERS*48+(9+8+7+6)*32;
  return s8_query_start(c)+S8_QUERIES*stride;
}
