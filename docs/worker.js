// Runs the real Python package in WebAssembly, off the main thread.
// The loader is pinned by version and checked against its hash.
const BASE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";
const LOADER_HASH = "sha384-VR+eYp8LZKGhhQ7Nql3TONJIMizM0VRxz87k6V7IyuQHElicjy7ULmkOuB2LFR3b";

const ready = (async () => {
  const src = await fetch(BASE + "pyodide.mjs", { integrity: LOADER_HASH });
  const url = URL.createObjectURL(new Blob([await src.text()], { type: "text/javascript" }));
  const { loadPyodide } = await import(url);
  const py = await loadPyodide({ indexURL: BASE });
  const pkg = await fetch("package.zip");
  if (!pkg.ok) throw new Error("package.zip is missing; run docs/build.py");
  py.unpackArchive(await pkg.arrayBuffer(), "zip");
  return { py, bridge: py.pyimport("bridge") };
})();
ready.then(() => postMessage({ ready: true }), (e) => postMessage({ ready: false, error: String(e) }));

let mounted = false;
onmessage = async ({ data: { id, fn, args = [], file } }) => {
  try {
    const { py, bridge } = await ready;
    if (file) {
      // mount rather than copy, so a multi-gigabyte file is read in place
      if (mounted) py.FS.unmount("/upload");
      else py.FS.mkdirTree("/upload");
      py.FS.mount(py.FS.filesystems.WORKERFS, { files: [file] }, "/upload");
      mounted = true;
      args = ["/upload/" + file.name];
    }
    postMessage({ id, result: JSON.parse(bridge[fn](...args)) });
  } catch (e) {
    postMessage({ id, error: String(e.message || e).trim().split("\n").pop() });
  }
};
