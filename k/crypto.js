// Общее для кабинета и панели тренера: шифрование кодом (AES-GCM, ключ через PBKDF2).
const KC = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = u => btoa(String.fromCharCode(...u));
  const ub = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const norm = c => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const salt = () => b64(crypto.getRandomValues(new Uint8Array(16)));
  async function key(secret, saltB64) {
    const base = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({name: "PBKDF2", salt: ub(saltB64), iterations: 200000, hash: "SHA-256"}, base, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  }
  async function seal(obj, k) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({name: "AES-GCM", iv}, k, enc.encode(JSON.stringify(obj)));
    return {i: b64(iv), c: b64(new Uint8Array(ct))};
  }
  async function open(box, k) {
    try { return JSON.parse(dec.decode(await crypto.subtle.decrypt({name: "AES-GCM", iv: ub(box.i)}, k, ub(box.c)))); }
    catch (e) { return null; }
  }
  function newCode() {
    const A = "ABCDEFGHJKMNPQRSTUVWXYZ23456789", r = crypto.getRandomValues(new Uint32Array(12));
    const s = Array.from(r, x => A[x % A.length]).join("");
    return s.slice(0, 4) + "-" + s.slice(4, 8) + "-" + s.slice(8);
  }
  return {seal, open, key, salt, norm, newCode};
})();
