// STATIC=true builds read frozen JSON from ./demo-data (one-click demo, no server). Otherwise talk to the FastAPI backend.
export const STATIC = import.meta.env.VITE_STATIC === "true";

const staticFile = (path) => {
  const [p, q] = path.split("?");
  const key = p.replace(/^\//, "").replace(/\//g, "__") + (q && q.includes("include_rejected=true") ? "__rej" : "");
  return `./demo-data/${encodeURIComponent(key)}.json`;
};

let evidenceMap = null;
export async function get(path) {
  if (STATIC) {
    if (path.startsWith("/evidence/")) {
      evidenceMap = evidenceMap || (await (await fetch("./demo-data/evidence_all.json")).json());
      const e = evidenceMap[path.split("/")[2]];
      if (!e) throw new Error("evidence not in snapshot");
      return e;
    }
    const r = await fetch(staticFile(path));
    if (!r.ok) throw new Error(`${path}: not in snapshot`);
    return r.json();
  }
  const r = await fetch(`/api${path}`);
  if (!r.ok) throw new Error(`${path}: ${r.status} ${await r.text()}`);
  return r.json();
}
export async function post(path) {
  if (STATIC) throw new Error("read-only demo");
  const r = await fetch(`/api${path}`, { method: "POST" });
  if (!r.ok) throw new Error(`${path}: ${r.status} ${await r.text()}`);
  return r.json();
}
