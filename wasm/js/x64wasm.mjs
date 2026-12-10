// The Worker's side of kernel/x64wasm (kernel/src/web/jit.rs): the
// modules the translator makes from a program's x86-64 code, compiled
// and instantiated on the kernel's own shared memory and placed in this
// Worker's function table, which the kernel calls them through.
//
// One kernel instance per Worker, so one table per Worker: a module is
// compiled once per Worker that runs it (module ids are global, so a
// Worker the pool hands to another thread keeps what it compiled).
//
// worker.mjs adds `jitImports(...)` to its `gala` imports; the kernel is
// linked with `--export-table --growable-table` (xtask's
// `wasm_rustflags`), so the table is `exports.__indirect_function_table`
// and can grow. The page bundle carries this file (xtask's PAGE_LOADER).
//
// Imports given to the kernel:
//   gala_jit_bind(id, ptr, len) -> slot   module `id` from the `len`
//     bytes at `ptr` (only read when this Worker has not compiled it):
//     its `run`'s slot in the table; 0 if it does not compile or
//     instantiate (the reason in the log: a translator bug, which
//     x64wasm's tests exist to catch).
//   gala_jit_drop(id)                     module `id` is dropped: its
//     slot freed for the next.

export function jitImports({ memory, table, log }) {
  // Module id -> its slot in the table.
  const slots = new Map();
  // Slots freed, reused before the table grows.
  const free = [];
  const stats = { compiled: 0, bytes: 0, refused: 0, dropped: 0, ms: 0 };

  const tableOf = () => {
    const t = table();
    if (!t) throw new Error('x64wasm: the kernel exports no function table (--export-table)');
    return t;
  };

  return {
    stats,
    imports: {
      gala_jit_bind: (id, ptr, len) => {
        const known = slots.get(id);
        if (known !== undefined) return known;
        const started = performance.now();
        try {
          // A copy: compilation takes no view of shared memory, and the
          // kernel may reuse the bytes' memory once this returns.
          const bytes = new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0).slice();
          // Synchronous compilation: a Worker may compile any size so.
          const module = new WebAssembly.Module(bytes);
          const instance = new WebAssembly.Instance(module, { env: { memory } });
          const t = tableOf();
          const slot = free.length ? free.pop() : t.grow(1);
          t.set(slot, instance.exports.run);
          slots.set(id, slot);
          stats.compiled++;
          stats.bytes += bytes.length;
          stats.ms += performance.now() - started;
          return slot;
        } catch (e) {
          stats.refused++;
          log(`x64wasm: module ${id} (${len} bytes) refused by this Worker: ${e instanceof Error ? e.message : e}\n`);
          return 0;
        }
      },
      gala_jit_drop: (id) => {
        const slot = slots.get(id);
        if (slot === undefined) return;
        slots.delete(id);
        tableOf().set(slot, null);
        free.push(slot);
        stats.dropped++;
      },
    },
  };
}
