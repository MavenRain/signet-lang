#include "editor/wire.h"
#include "kernel/finite.h"

static unsigned checks(const Object *o) {
  const Static *s = o->kernel;
  unsigned mask = CONVERSION | NORMALIZE | TOTALITY | RANGE_CHECK | CARRY | DIVISOR
                  | ADMISSION | ERASURE | LOWERING | BOUNDS;
  if (s && (s->kind == STATIC_LAW || s->kind == STATIC_DESCENT ||
            s->kind == STATIC_ALGEBRA || (s->cube && s->cube->type->tag == C_PATH)))
    mask |= PROOF | TEST;
  if (s && s->kind == STATIC_REPLY) mask |= CONTRACT;
  return mask;
}

/* Store the same structure that verify_entry compared, including the
   erased source work and the bounds for a complete local entry. */
static void entry(Writer *w, const IrEvidence *e) {
  const struct IrRecord *r = e->source->record;
  size_t i;
  u64(w, e->low);
  u64(w, e->high);
  u32(w, e->source_steps);
  u32(w, e->source_depth);
  u32(w, e->fold_steps);
  u32(w, e->input_bytes);
  u32(w, e->output_bytes);
  u32(w, e->witness_bytes);
  u32(w, e->trace_bytes);
  u32(w, e->envelope_bytes);
  u32(w, e->steps);
  u32(w, e->heap_bytes);
  u32(w, e->stack_words);
  u32(w, e->live_bytes);
  u32(w, e->code_bytes);
  u32(w, (uint32_t)r->size);
  for (i = 0; i < r->size && !w->d->set; ++i) u64(w, r->words[i]);
}

static void witness(Batch *b, Object *o, Writer *w) {
  const Admission *a = b->machine.admission;
  const SourceProof *s = o->scalar ? a->proof + (o->scalar - b->machine.defs) : NULL;
  unsigned i;
  byte(w, SG_CHECKER);
  byte(w, SG_PROFILE);
  byte(w, o->kernel ? 1 + o->kernel->kind : 0);
  byte(w, s != NULL);
  if (!s) return;
  u32(w, s->steps);
  u32(w, s->depth);
  u32(w, s->folds);
  u64(w, s->output.low);
  u64(w, s->output.high);
  byte(w, s->record != NULL);
  if (!s->record) return;
  for (i = 0; i < a->program.func_count; ++i) {
    const IrEvidence *e = a->program.funcs[i].evidence;
    if (e && e->source == s) {
      o->obligations |= CONTRACT;
      entry(w, e);
      return;
    }
  }
  diag_fail(w->d, "DB_EVIDENCE", w->name, "no entry for the source record");
}

/* Include all reachable bodies. This deliberately covers a branch
   even when conversion read only the other branch. A transitive edge
   has no syntax count. Keep first occurrence order, independent of
   declaration numbers or the names in this snapshot. */
static Edge *include(Batch *b, Object *o, Edge *edges, unsigned *seen, unsigned target) {
  unsigned k = b->items[target].representative;
  if (++b->graph_work > SG_GRAPH_WORK) return NULL;
  if (!seen[k]) {
    if (b->edges >= SG_EDGES) return NULL;
    ++b->edges;
    edges[o->edges++] = (Edge){.target = k, .kinds = o->obligations};
    seen[k] = o->edges;
  }
  return edges + seen[k] - 1;
}

static int dependencies(Batch *b, Object *o, Edge *edges, unsigned *seen, Writer *w) {
  const Reference *r;
  unsigned j;
  for (r = o->refs; r; r = r->next) {
    const Object *dep = b->items + r->index;
    unsigned before = o->edges;
    Edge *e = include(b, o, edges, seen, r->index);
    if (!e) return 0;
    if (r->in_type) {
      ++e->types;
      e->kinds |= TYPE_EDGE;
    } else {
      ++e->terms;
      e->kinds |= TERM_EDGE;
    }
    if (before != o->edges)
      for (j = 0; j < dep->edges; ++j)
        if (!include(b, o, edges, seen, dep->out[j].target)) return 0;
  }
  byte(w, 1);
  u32(w, o->edges);
  for (j = 0; j < o->edges; ++j) {
    const Edge *e = edges + j;
    put(w, b->items[e->target].hash.b, 32);
    u32(w, e->kinds);
    u32(w, e->terms);
    u32(w, e->types);
    seen[e->target] = 0;
  }
  return !w->d->set;
}

int construct_graph(Batch *b, Diag *d) {
  Arena *a = b->machine.arena;
  Edge *edges = arena_alloc(a, b->count * sizeof *edges);
  unsigned i, *seen = arena_alloc(a, b->count * sizeof *seen);
  if (!edges || !seen) return diag_fail(d, "OOM", NULL, "no space for the graph");
  for (i = 0; i < b->count; ++i) {
    Object *o = b->items + i;
    Writer w = {.a = a, .d = d, .name = o->decl->name}, deps = w;
    o->obligations |= checks(o);
    witness(b, o, &w);
    if (!dependencies(b, o, edges, seen, &deps))
      return diag_fail(d, "DB_LIMIT", w.name, "edge count or graph work limit");
    if (o->edges) {
      o->out = arena_alloc(a, o->edges * sizeof *edges);
      if (!o->out) return diag_fail(d, "OOM", w.name, "no space for edges");
      memcpy(o->out, edges, o->edges * sizeof *edges);
    }
    o->dependencies = identify(EVIDENCE_ID, written(&deps));
    u32(&w, o->obligations);
    put(&w, o->hash.b, 32);
    put(&w, o->type.b, 32);
    put(&w, o->dependencies.b, 32);
    if (d->set) return 0;
    o->evidence = written(&w);
  }
  return 1;
}
