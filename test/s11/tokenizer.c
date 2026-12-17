/* Optional measurement executable. Use only the local rank bytes and
   tiktoken's ordinary encoder. No registry, download or cache lookup. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define RANK_BYTES 1681126
#define RANK_HASH "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"

/* cl100k_base from tiktoken_ext/openai_public.py, version 0.13.0. */
static const char pattern[] =
  "'(?i:[sdmt]|ll|ve|re)|[^\\r\\n\\p{L}\\p{N}]?+\\p{L}++|\\p{N}{1,3}+|"
  " ?[^\\s\\p{L}\\p{N}]++[\\r\\n]*+|\\s++$|\\s*[\\r\\n]|\\s+(?!\\S)|\\s";

static void fail(const char *why) {
  if (Py_IsInitialized() && PyErr_Occurred()) PyErr_Print();
  fprintf(stderr, "tokenizer: %s\n", why);
  exit(2);
}

static PyObject *needed(PyObject *v) {
  if (!v) fail("local Python API call failed");
  return v;
}

static void digest(const char *bytes, size_t len, char hex[65]) {
  PyObject *lib = needed(PyImport_ImportModule("hashlib"));
  PyObject *value = needed(PyObject_CallMethod(lib, "sha256", "y#", bytes, (Py_ssize_t)len));
  PyObject *text = needed(PyObject_CallMethod(value, "hexdigest", NULL));
  const char *hash = PyUnicode_AsUTF8(text);
  if (!hash || strlen(hash) != 64) fail("bad SHA-256 result");
  memcpy(hex, hash, 65);
  Py_DECREF(text);
  Py_DECREF(value);
  Py_DECREF(lib);
}

static size_t read_local(const char *path, char *data, size_t limit, const char *error) {
  struct stat st;
  size_t n;
  FILE *f;
  if (strstr(path, "://") || stat(path, &st) || !S_ISREG(st.st_mode) ||
      st.st_size <= 0 || (size_t)st.st_size > limit) fail(error);
  f = fopen(path, "rb");
  if (!f) fail(error);
  n = fread(data, 1, limit, f);
  if (n != (size_t)st.st_size || getc(f) != EOF || ferror(f) || fclose(f)) fail(error);
  data[n] = 0;
  return n;
}

/* The digest covers the exact buffer being decoded. No second open. */
static PyObject *rank_table(const char *data) {
  PyObject *lib = needed(PyImport_ImportModule("binascii"));
  PyObject *table = needed(PyDict_New());
  long index = 0;
  while (*data) {
    const char *space = strchr(data, ' ');
    PyObject *key, *rank;
    char *end;
    if (!space) fail("missing rank delimiter");
    if (strtol(space + 1, &end, 10) != index || *end != '\n') fail("bad rank row");
    key = needed(PyObject_CallMethod(lib, "a2b_base64", "y#", data, (Py_ssize_t)(space - data)));
    rank = needed(PyLong_FromLong(index++));
    if (PyDict_SetItem(table, key, rank)) fail("rank insertion failed");
    Py_DECREF(rank);
    Py_DECREF(key);
    data = end + 1;
  }
  if (index != 100256 || PyDict_Size(table) != index) fail("bad rank count");
  Py_DECREF(lib);
  return table;
}

static PyObject *encoding(const char *data) {
  PyObject *lib = needed(PyImport_ImportModule("tiktoken"));
  PyObject *version = needed(PyObject_GetAttrString(lib, "__version__"));
  PyObject *type, *args, *kwargs, *ranks, *enc;
  if (PyUnicode_CompareWithASCIIString(version, "0.13.0")) fail("requires tiktoken 0.13.0");
  type = needed(PyObject_GetAttrString(lib, "Encoding"));
  ranks = rank_table(data);
  args = needed(Py_BuildValue("(s)", "cl100k_base"));
  kwargs = needed(Py_BuildValue("{s:s,s:O,s:{}}", "pat_str", pattern, "mergeable_ranks", ranks,
                                "special_tokens"));
  enc = needed(PyObject_Call(type, args, kwargs));
  Py_DECREF(kwargs);
  Py_DECREF(args);
  Py_DECREF(ranks);
  Py_DECREF(type);
  Py_DECREF(version);
  Py_DECREF(lib);
  return enc;
}

static size_t count(PyObject *enc, const char *text, size_t len) {
  PyObject *input = needed(PyUnicode_DecodeASCII(text, (Py_ssize_t)len, "strict"));
  PyObject *ids = needed(PyObject_CallMethod(enc, "encode_ordinary", "(O)", input));
  PyObject *back = needed(PyObject_CallMethod(enc, "decode", "(O)", ids));
  Py_ssize_t n = PyList_Size(ids);
  if (n <= 0 || PyObject_RichCompareBool(input, back, Py_EQ) != 1) fail("round trip failed");
  Py_DECREF(back);
  Py_DECREF(ids);
  Py_DECREF(input);
  return (size_t)n;
}

static void known_ids(PyObject *enc) {
  PyObject *ids = needed(PyObject_CallMethod(enc, "encode_ordinary", "s", "hello world"));
  if (PyList_Size(ids) != 2 || PyLong_AsLong(PyList_GetItem(ids, 0)) != 15339 ||
      PyLong_AsLong(PyList_GetItem(ids, 1)) != 1917 ||
      count(enc, "2 + 2 = 4", 9) != 7) fail("wrong cl100k_base encoding");
  Py_DECREF(ids);
}

static void measure(PyObject *enc, const char *path, const char *marker) {
  char data[8193], hash[65];
  size_t n = read_local(path, data, sizeof data - 1, "missing or oversized comparison input");
  const char *cut = marker ? strstr(data, marker) : NULL;
  if (strlen(data) != n || data[n - 1] != '\n' || strchr(data, '\r')) fail("expected LF text");
  digest(data, n, hash);
  printf("%s\t%zu\t", path, count(enc, data, n));
  if (marker) {
    size_t prefix;
    if (!cut || strstr(cut + 1, marker)) fail("missing or ambiguous comparison boundary");
    if (*cut == '\n') ++cut;
    prefix = (size_t)(cut - data);
    printf("%zu\t%zu\t", count(enc, data, prefix), count(enc, cut, n - prefix));
  } else fputs("-\t-\t", stdout);
  puts(hash);
}

#define TASK(name) \
  measure(enc, "docs/tokens/" name ".txt", NULL); \
  measure(enc, "docs/tokens/" name ".lang", "def vectors : Path"); \
  measure(enc, "docs/tokens/" name "-python.md", "\n    ["); \
  measure(enc, "docs/tokens/" name ".rs", "#[test]")

int main(int argc, char **argv) {
  const char *usage = "expected a local cl100k_base rank file";
  static char data[RANK_BYTES + 1];
  char hash[65];
  PyConfig config;
  PyStatus status;
  PyObject *enc;
  if (argc != 2 || read_local(argv[1], data, RANK_BYTES, usage) != RANK_BYTES) fail(usage);
  PyConfig_InitIsolatedConfig(&config);
  config.write_bytecode = 0;
  status = Py_InitializeFromConfig(&config);
  PyConfig_Clear(&config);
  if (PyStatus_Exception(status)) fail("cannot initialize local Python");
  digest(data, RANK_BYTES, hash);
  if (strcmp(hash, RANK_HASH)) fail("wrong rank digest");
  enc = encoding(data);
  known_ids(enc);
  puts("file\twhole\tprefix\tcheck\tsha256");
  TASK("field");
  TASK("quorum");
  TASK("history");
  measure(enc, "test/s11/refuse/field.lang", NULL);
  measure(enc, "test/s11/refuse/quorum.lang", NULL);
  measure(enc, "test/s11/refuse/quorum-product.lang", NULL);
  measure(enc, "test/s11/refuse/history.lang", NULL);
  Py_DECREF(enc);
  return Py_FinalizeEx() || ferror(stdout) || fflush(stdout) ? 2 : 0;
}
