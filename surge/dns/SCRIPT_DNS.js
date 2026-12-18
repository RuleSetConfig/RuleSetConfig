// SPDX-License-Identifier: GPL-3.0-only
// RuleSetConfig, 2026-12-18. Standalone Surge DNS resolver.
// Based on the interface of https://github.com/xream/scripts/blob/main/surge/modules/dns/dns.js
(() => {
  "use strict";

  const A = 1;
  const AAAA = 28;
  const MEDIA = "application/dns-message";
  const MAX_TTL = 0x7fffffff;
  const EMPTY = { addresses: [], ttl: 0 };
  const FAILURE = { kind: "failure" };
  const args = Object.create(null);

  function log(message) {
    if (args.log === "1") console.log("[SCRIPT_DNS] " + message);
  }

  function unescapeValue(value) {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  function readArguments() {
    const text = typeof $argument === "string" ? $argument : "";
    for (const field of text.split("&")) {
      const split = field.indexOf("=");
      if (split < 1) continue;
      const key = field.slice(0, split).trim();
      const value = field.slice(split + 1).trim();
      args[key] = key === "doh" && /^https:\/\//i.test(value) ? value : unescapeValue(value).trim();
    }
  }

  function numberOption(key, defaultValue, min, max) {
    const value = args[key];
    if (!value || (key === "ttl" && value.toLowerCase() === "auto")) return defaultValue;
    if (!/^\d+$/.test(value) || +value < min || +value > max) throw new Error("Invalid " + key);
    return Number(value);
  }

  function ipv4(text) {
    const parts = text.split(".");
    if (parts.length !== 4 || parts.some(s => !/^(0|[1-9]\d{0,2})$/.test(s) || +s > 255)) return null;
    return parts.map(Number);
  }

  function parseIP(text) {
    if (!text || text.length > 45) return null;
    if (!text.includes(":")) return ipv4(text);
    if (text.includes(".")) {
      const end = text.lastIndexOf(":") + 1;
      const v4 = ipv4(text.slice(end));
      if (!v4) return null;
      text = text.slice(0, end) + (v4[0] * 256 + v4[1]).toString(16) + ":" +
        (v4[2] * 256 + v4[3]).toString(16);
    }
    const parts = text.split("::");
    if (parts.length > 2) return null;
    const left = parts[0] ? parts[0].split(":") : [];
    const right = parts[1] ? parts[1].split(":") : [];
    const missing = 8 - left.length - right.length;
    if (parts.length === 1 ? missing !== 0 : missing < 1) return null;
    const bytes = [];
    for (const word of [...left, ...Array(missing).fill("0"), ...right]) {
      if (!/^[\da-f]{1,4}$/i.test(word)) return null;
      const value = parseInt(word, 16);
      bytes.push(value >> 8, value & 255);
    }
    return bytes;
  }

  function usableSubnet(bytes) {
    const [a, b] = bytes;
    if (bytes.length === 16) return (a & 0xe0) === 0x20;
    return a !== 0 && a !== 10 && a !== 127 && a < 224 &&
      !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && b === 168) &&
      !(a === 198 && (b === 18 || b === 19));
  }

  function clientSubnet() {
    let value = (args.edns || "off").toLowerCase();
    if (value === "off" || value === "0") return null;
    const automatic = value === "auto";
    if (automatic) {
      try {
        const cache = JSON.parse($persistentStore.read("lastNetworkInfoEvent"));
        value = typeof cache?.CN_IP === "string" ? cache.CN_IP.trim() : "";
      } catch {
        value = "";
      }
    }
    let bytes = parseIP(value);
    if (bytes?.length === 16 && bytes[10] === 255 && bytes[11] === 255 &&
        bytes.slice(0, 10).every(b => b === 0)) bytes = bytes.slice(12);
    if (automatic && (!bytes || !usableSubnet(bytes))) {
      log("No usable cached CN_IP. Sending DNS queries without ECS.");
      return null;
    }
    if (!bytes) throw new Error("Invalid edns address");
    const v4 = bytes.length === 4;
    return { family: v4 ? 1 : 2, prefix: v4 ? 24 : 56, bytes: bytes.slice(0, v4 ? 3 : 7) };
  }

  function endpoints(domain) {
    const urls = [...new Set(args.doh.split(",").map(url => url.trim()))];
    if (urls.length > 8) throw new Error("Too many DoH endpoints");
    for (const url of urls) {
      const match = /^https:\/\/(\[[\da-f:.]+\]|[a-z\d.-]+)(?::(\d{1,5}))?(?:[/?][^\s#\\]*)?$/i.exec(url);
      if (!match || (match[2] && (+match[2] < 1 || +match[2] > 65535))) {
        throw new Error("Invalid HTTPS endpoint");
      }
      const host = match[1].toLowerCase().replace(/\.$/, "");
      if (host.startsWith("[")) {
        if (parseIP(host.slice(1, -1))?.length !== 16) throw new Error("Invalid IPv6 endpoint");
      } else if (!host || host.startsWith(".") || host.includes("..")) {
        throw new Error("Invalid DoH hostname");
      }
      if (host === domain) return [];
    }
    return urls;
  }

  function makeName(domain) {
    if (!domain || domain.length > 253) throw new Error("Invalid DNS name");
    const bytes = [];
    for (const label of domain.split(".")) {
      if (!/^[a-z0-9_-]{1,63}$/.test(label)) throw new Error("Invalid DNS label");
      bytes.push(label.length);
      for (let i = 0; i < label.length; i++) bytes.push(label.charCodeAt(i));
    }
    bytes.push(0);
    return bytes;
  }

  function makePacket(name, type, ecs) {
    const bytes = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, ecs ? 1 : 0, ...name, 0, type, 0, 1];
    if (ecs) {
      const length = ecs.bytes.length + 4;
      bytes.push(0, 0, 41, 4, 208, 0, 0, 0, 0, 0, length + 4,
        0, 8, 0, length, 0, ecs.family, ecs.prefix, 0, ...ecs.bytes);
    }
    return new Uint8Array(bytes);
  }

  function base64url(bytes) {
    if (typeof bytes.toBase64 === "function") {
      return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
    }
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let value = 0, bits = 0, output = "";
    for (const byte of bytes) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 6) {
        bits -= 6;
        output += alphabet[(value >>> bits) & 63];
      }
    }
    return bits ? output + alphabet[(value << (6 - bits)) & 63] : output;
  }

  function getUrl(url, payload) {
    const split = url.indexOf("?");
    const path = split < 0 ? url : url.slice(0, split);
    const fields = split < 0 ? [] : url.slice(split + 1).split("&").filter(field =>
      field && unescapeValue(field.split("=", 1)[0]) !== "dns"
    );
    fields.push("dns=" + payload);
    return path + "?" + fields.join("&");
  }

  function addressText(bytes) {
    if (bytes.length === 4) return bytes.join(".");
    const words = [];
    let best = -1, longest = 1, run = 0;
    for (let i = 0; i < 16; i += 2) {
      const word = bytes[i] * 256 + bytes[i + 1];
      words.push(word.toString(16));
      run = word === 0 ? run + 1 : 0;
      if (run > longest) {
        longest = run;
        best = words.length - run;
      }
    }
    if (best < 0) return words.join(":");
    return words.slice(0, best).join(":") + "::" + words.slice(best + longest).join(":");
  }

  function decode(bytes, domain, type) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 12 || bytes.length > 65535) {
      throw new Error("Invalid DNS message size");
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const flags = view.getUint16(2);
    if (view.getUint16(0) || (flags & 0xf840) !== 0x8000 || view.getUint16(4) !== 1) {
      throw new Error("Unexpected DNS header");
    }
    if (flags & 0x0200) throw new Error("Truncated DNS response");
    let offset = 12;

    function readName() {
      let pos = offset, ceiling = offset, resume = 0, jumps = 0;
      let name = "";
      for (;;) {
        if (pos >= bytes.length) throw new Error("Truncated name");
        const length = bytes[pos++];
        if (!length) {
          offset = resume || pos;
          return name;
        }
        if (length >= 192) {
          if (pos >= bytes.length || ++jumps > 128) throw new Error("Invalid compression");
          const target = ((length & 63) << 8) | bytes[pos++];
          if (target < 12 || target >= ceiling) throw new Error("Invalid compression offset");
          if (!resume) resume = pos;
          pos = ceiling = target;
          continue;
        }
        if (length > 63 || pos + length > bytes.length) throw new Error("Invalid label");
        if (name) name += ".";
        if (name.length + length > 253) throw new Error("Name too long");
        for (let end = pos + length; pos < end; pos++) {
          const byte = bytes[pos];
          if (byte === 46) throw new Error("Embedded dot in DNS label");
          name += String.fromCharCode(byte >= 65 && byte <= 90 ? byte + 32 : byte);
        }
      }
    }

    if (readName() !== domain || view.getUint16(offset) !== type || view.getUint16(offset + 2) !== 1) {
      throw new Error("DNS question mismatch");
    }
    offset += 4;

    const count = view.getUint16(6);
    const authorityEnd = count + view.getUint16(8);
    const end = authorityEnd + view.getUint16(10);
    const records = new Map();
    let extended, hasNS = false, hasSOA = false;
    for (let i = 0; i < end; i++) {
      const owner = readName();
      const kind = view.getUint16(offset);
      const cls = view.getUint16(offset + 2);
      const ttl = view.getUint32(offset + 4);
      const size = view.getUint16(offset + 8);
      offset += 10;
      const next = offset + size;
      if (next > bytes.length) throw new Error("Truncated DNS record");
      if (kind === 41) {
        if (i < authorityEnd || owner || extended !== undefined) throw new Error("Invalid OPT record");
        extended = ttl >>> 24;
      } else if (i < count && cls === 1 && (kind === type || kind === 5)) {
        let record = records.get(owner);
        if (!record) {
          record = { ttl: MAX_TTL, addresses: new Set(), target: "" };
          records.set(owner, record);
        }
        record.ttl = Math.min(record.ttl, ttl > MAX_TTL ? 0 : ttl);
        if (kind === 5) {
          const target = readName();
          if (offset !== next || !target || record.addresses.size ||
              (record.target && record.target !== target)) throw new Error("Invalid CNAME");
          record.target = target;
        } else {
          if (record.target || size !== (type === A ? 4 : 16)) throw new Error("Invalid address");
          record.addresses.add(addressText(bytes.subarray(offset, next)));
        }
      } else if (i >= count && i < authorityEnd && cls === 1) {
        if (kind === 2) hasNS = true;
        if (kind === 6) hasSOA = true;
      }
      offset = next;
    }
    if (offset !== bytes.length) throw new Error("Unexpected trailing data");

    const rcode = ((extended || 0) << 4) | (flags & 15);
    if (rcode === 3) return { kind: "nxdomain" };
    if (rcode !== 0) throw new Error("DNS response code " + rcode);
    let owner = domain, ttl = MAX_TTL;
    const visited = new Set();
    while (records.has(owner)) {
      if (visited.has(owner) || visited.size > 32) throw new Error("Invalid CNAME chain");
      visited.add(owner);
      const record = records.get(owner);
      ttl = Math.min(ttl, record.ttl);
      if (!record.target) return { kind: "answer", addresses: [...record.addresses], ttl };
      owner = record.target;
    }
    if (hasNS && !hasSOA) throw new Error("DNS referral");
    return { kind: "nodata" };
  }

  function parseReply(error, response, data, domain, type) {
    if (error || !response) throw new Error("DoH transport error");
    if (Number(response.status) !== 200) throw new Error("HTTP status " + Number(response.status));
    let contentType = "", age = 0;
    for (const [key, value] of Object.entries(response.headers || {})) {
      const name = key.toLowerCase();
      if (name === "content-type") contentType = String(value).split(";")[0].trim().toLowerCase();
      if (name === "age" && /^\d+$/.test(String(value).trim())) age = Number(value);
    }
    if (contentType !== MEDIA) throw new Error("Unexpected DoH media type");
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
    const result = decode(bytes, domain, type);
    if (result.kind === "answer") result.ttl = Math.max(0, result.ttl - age);
    return result;
  }

  function lookup(options, type) {
    const { domain, name, ecs, method, urls, timeout } = options;
    const packet = makePacket(name, type, ecs);
    const encoded = method === "get" ? base64url(packet) : "";
    const label = type === A ? "A" : "AAAA";
    return new Promise(resolve => {
      let remaining = urls.length;
      let negative, timer, settled = false;

      function finish(result) {
        if (settled) return;
        settled = true;
        if (typeof clearTimeout === "function") clearTimeout(timer);
        resolve(result);
      }

      timer = setTimeout(() => {
        if (settled) return;
        log(label + " lookup timed out.");
        finish(negative || FAILURE);
      }, timeout * 1000 + 100);

      for (let index = 0; index < urls.length && !settled; index++) {
        const url = urls[index];
        const request = {
          url: encoded ? getUrl(url, encoded) : url,
          headers: { Accept: MEDIA },
          timeout,
          "binary-mode": true,
          "auto-cookie": false,
          "auto-redirect": false,
        };
        if (args.policy && args.policy !== "0") request.policy = args.policy;
        if (method === "post") {
          request.headers["Content-Type"] = MEDIA;
          request.body = packet;
        }

        let handled = false;
        function receive(error, response, data) {
          if (handled || settled) return;
          handled = true;
          const source = label + " upstream #" + (index + 1) + " ";
          try {
            const result = parseReply(error, response, data, domain, type);
            if (result.kind === "answer") {
              log(source + "returned " + result.addresses.length + " address(es).");
              finish(result);
              return;
            }
            if (!negative || result.kind === "nodata") negative = result;
            log(source + "returned " + result.kind.toUpperCase() + ".");
          } catch (exception) {
            log(source + "failed (" + exception.message + ").");
          }
          if (--remaining === 0) finish(negative || FAILURE);
        }
        try {
          $httpClient[method](request, receive);
        } catch {
          receive(true);
        }
      }
    });
  }

  async function resolveDomain() {
    readArguments();
    if (!args.doh) return {};
    if (typeof $domain !== "string" || !/^[\x21-\x7e]+$/.test($domain)) {
      throw new Error("Invalid domain");
    }
    const domain = $domain.toLowerCase().replace(/\.$/, "");
    const urls = endpoints(domain);
    if (!urls.length) return {};

    const mode = (args.type || "dual").toLowerCase();
    const types = {
      __proto__: null,
      dual: [A, AAAA],
      a: [A],
      aaaa: [AAAA],
      "v4-only": [A],
      "v6-only": [AAAA],
      "prefer-v4": [A, AAAA],
      "prefer-v6": [AAAA, A],
    }[mode];
    if (!types) throw new Error("Invalid DNS mode");
    const method = (args.method || "post").toLowerCase();
    if (method !== "post" && method !== "get") throw new Error("Invalid DoH method");
    const ttl = numberOption("ttl", MAX_TTL, 0, MAX_TTL);
    const timeout = numberOption("timeout", 2, 1, 5);
    const options = { domain, name: makeName(domain), urls, method, timeout, ecs: clientSubnet() };

    let results;
    if (mode === "dual") {
      results = await Promise.all(types.map(type => lookup(options, type)));
    } else {
      const first = await lookup(options, types[0]);
      results = [first];
      if (types.length > 1 && first.kind !== "answer" && first.kind !== "nxdomain") {
        results.push(await lookup(options, types[1]));
      }
    }
    const answers = results.filter(result => result.kind === "answer");
    if (answers.length) {
      return {
        addresses: answers.flatMap(result => result.addresses),
        ttl: Math.min(ttl, ...answers.map(result => result.ttl)),
      };
    }
    if (results.some(result => result.kind === "nxdomain")) return EMPTY;
    if (results.includes(FAILURE)) throw new Error("DoH resolution failed");
    return EMPTY;
  }

  resolveDomain().then(
    result => $done(result),
    error => {
      log(error.message + ".");
      $done(args.fallback === "1" ? {} : EMPTY);
    }
  );
})();
