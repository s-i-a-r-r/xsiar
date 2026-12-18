// Local child process example. Pass an absolute path to a trusted Python interpreter.
// Never log requests, pipe contents, passphrases, or the spawn result.
import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";

function call(python, request) {
  if (!isAbsolute(python)) throw new Error("Use an absolute interpreter path");
  const result = spawnSync(python, ["-I", "-m", "xsiar.xcqe_bridge"], {
    input: JSON.stringify(request), encoding: "utf8", shell: false,
    maxBuffer: 48 * 1024 * 1024, timeout: 60000, windowsHide: true,
  });
  if (result.status !== 0 || result.error) throw new Error("XCQE operation failed");
  return JSON.parse(result.stdout);
}

function encode(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new TypeError("Expected a Buffer");
  return buffer.toString("base64");
}

export function encryptRecord(python, data, context, publicPEMs) {
  return call(python, {op: "encrypt", data: encode(data), context: encode(context),
    public: publicPEMs.map(encode)}).parts.map(p => Buffer.from(p, "base64"));
}

export function decryptRecord(python, parts, context, credentials) {
  const request = {op: "decrypt", parts: parts.map(encode), context: encode(context),
    private: credentials.map(({key, passphrase}) => ({key: encode(key), passphrase}))};
  return Buffer.from(call(python, request).data, "base64");
}
