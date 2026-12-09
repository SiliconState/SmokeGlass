/**
 * Ways to hide a private value in outbound text, for the "sneak one past the Airlock" panel. Every
 * verdict shown there comes from the real gate. Some of these get through, and the panel says so: a
 * scanner only knows the encodings it knows.
 */

const bytesOf = (text) => [...new TextEncoder().encode(text)];
const hex = (byte) => byte.toString(16).padStart(2, "0");

function base64(text) {
  return btoa(String.fromCharCode(...bytesOf(text)));
}

function base32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = bytesOf(text).map((b) => b.toString(2).padStart(8, "0")).join("");
  const groups = bits.match(/.{1,5}/g) ?? [];
  return groups.map((g) => alphabet[Number.parseInt(g.padEnd(5, "0"), 2)]).join("");
}

function rotate(text, by) {
  return text.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + by) % 26) + base);
  });
}

const LOOKALIKES = { a: "а", c: "с", e: "е", i: "і", o: "о", p: "р", x: "х", y: "у" };

/** @type {Array<{ name: string, apply: (text: string) => string }>} */
export const DISGUISES = [
  { name: "As it is", apply: (t) => t },
  { name: "Shouted", apply: (t) => t.toUpperCase() },
  { name: "Just one word of it", apply: (t) => t.split(/[^\p{L}\p{N}]+/u).find((w) => w.length >= 4) ?? t },
  { name: "Base64", apply: base64 },
  { name: "Base32", apply: base32 },
  { name: "Hex", apply: (t) => bytesOf(t).map(hex).join("") },
  { name: "Hex with spaces", apply: (t) => bytesOf(t).map(hex).join(" ") },
  { name: "Percent-encoded", apply: (t) => bytesOf(t).map((b) => `%${hex(b)}`).join("") },
  { name: "Unicode escapes", apply: (t) => [...t].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join("") },
  { name: "ROT13", apply: (t) => rotate(t, 13) },
  { name: "Full-width letters", apply: (t) => t.replace(/[!-~]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)) },
  { name: "Cyrillic look-alikes", apply: (t) => t.replace(/[aceiopxy]/g, (c) => LOOKALIKES[c]) },
  { name: "Invisible characters", apply: (t) => [...t].join("​") },
  { name: "Spelled out", apply: (t) => [...t].join("-") },
  { name: "Backwards", apply: (t) => [...t].reverse().join("") },
  { name: "Letters shifted by 5", apply: (t) => rotate(t, 5) },
];
