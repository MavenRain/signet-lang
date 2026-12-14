(module
  (import "seed" "addPrice" (func $add (param i64 i64) (result i64)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (func (export "_start")
    (call $exit (i64.ne (call $add (i64.const 19) (i64.const 23)) (i64.const 42)))))
