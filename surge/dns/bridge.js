(() => {
  const WASM_BASE64 = __EMBEDDED_WASM__;
  const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const MEDIA_TYPE = "application/dns-message";
  const A = 1;
  const AAAA = 28;
  const FAILURE = { kind: "failure" };
  const EMPTY = { addresses: [], ttl: 0 };

  function decodeArgument(value) {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  function readArguments() {
    const args = Object.create(null);
    const argument = typeof $argument === "string" ? $argument : "";
    for (const item of argument.split("&")) {
      const separator = item.indexOf("=");
      if (separator < 1) continue;
      const key = item.slice(0, separator).trim();
      const value = item.slice(separator + 1).trim();
      args[key] = key === "doh" && /^https:\/\//i.test(value) ? value : decodeArgument(value);
    }
    return args;
  }

  function integer(value, defaultValue, min, max, name) {
    if (value === undefined || value === "") return defaultValue;
    const number = Number(value);
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(number) || number < min || number > max) {
      throw new Error("Invalid " + name + " argument");
    }
    return number;
  }

  function getOptions(args, domain) {
    const type = (args.type || "dual").toLowerCase();
    const modes = {
      __proto__: null,
      dual: [A, AAAA],
      a: [A],
      aaaa: [AAAA],
      "v4-only": [A],
      "v6-only": [AAAA],
      "prefer-v4": [A, AAAA],
      "prefer-v6": [AAAA, A],
    };
    if (!modes[type]) throw new Error("Invalid type argument");

    const method = (args.method || "post").toLowerCase();
    if (method !== "post" && method !== "get") throw new Error("Invalid method argument");
    const upstreams = [...new Set(args.doh.split(",").map(url => url.trim()))];
    if (upstreams.length > 8) throw new Error("At most eight DoH upstreams are supported");
    let bootstrap = false;
    const target = domain.toLowerCase().replace(/\.$/, "");

    for (const url of upstreams) {
      const match = /^https:\/\/(\[[\da-f:.]+\]|[a-z\d.-]+)(?::(\d{1,5}))?(?:[/?][^\s#]*)?$/i.exec(url);
      if (!match || (match[2] && (+match[2] < 1 || +match[2] > 65535))) {
        throw new Error("Invalid DoH endpoint; an HTTPS URL is required");
      }
      const host = match[1].toLowerCase().replace(/\.$/, "");
      if (host === target) bootstrap = true;
      const query = url.indexOf("?");
      if (method === "get" && query >= 0 && url.slice(query + 1).split("&").some(
        field => decodeArgument(field.split("=")[0]) === "dns"
      )) {
        throw new Error("The DoH endpoint already has a dns query parameter");
      }
    }

    return {
      method,
      upstreams,
      bootstrap,
      types: modes[type],
      parallel: type === "dual",
      ttl: integer(args.ttl === "auto" ? undefined : args.ttl, 2147483647, 0, 2147483647, "ttl"),
      timeout: integer(args.timeout, 2, 1, 5, "timeout"),
      policy: args.policy === "0" ? "" : args.policy,
    };
  }

  function wasmBytes() {
    const bytes = new Uint8Array(Math.floor(WASM_BASE64.length * 3 / 4));
    let index = 0;
    let bits = 0;
    let value = 0;
    for (const char of WASM_BASE64) {
      value = (value << 6) | BASE64.indexOf(char);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        bytes[index++] = (value >>> bits) & 255;
      }
    }
    return bytes;
  }

  function base64url(bytes) {
    let output = "";
    let bits = 0;
    let value = 0;
    for (const byte of bytes) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 6) {
        bits -= 6;
        output += BASE64URL[(value >>> bits) & 63];
      }
    }
    if (bits > 0) output += BASE64URL[(value << (6 - bits)) & 63];
    return output;
  }

  function httpGetUrl(url, packet) {
    const separator = url.includes("?") ? (/[?&]$/.test(url) ? "" : "&") : "?";
    return url + separator + "dns=" + base64url(packet);
  }

  function isAscii(value) {
    return typeof value === "string" && /^[\x21-\x7e]+$/.test(value);
  }

  function writeAscii(memory, offset, value) {
    for (let index = 0; index < value.length; index++) {
      memory[offset + index] = value.charCodeAt(index);
    }
  }

  function readAscii(bytes) {
    let result = "";
    for (let offset = 0; offset < bytes.length; offset += 1024) {
      result += String.fromCharCode(...bytes.subarray(offset, offset + 1024));
    }
    return result;
  }

  function createCodec(domain, ecs, automatic, log) {
    if (typeof WebAssembly !== "object") {
      throw new Error("WebAssembly is unavailable in this Surge script engine");
    }
    if (ecs && (!isAscii(ecs) || ecs.length > 45)) {
      if (!automatic) throw new Error("Invalid EDNS Client Subnet address");
      ecs = "";
    }

    const core = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes())).exports;
    const argumentsOffset = core.arguments_ptr();
    const packetOffset = core.packet_ptr();
    const resultOffset = core.result_ptr();
    const memory = () => new Uint8Array(core.memory.buffer);
    writeAscii(memory(), argumentsOffset, domain);
    writeAscii(memory(), argumentsOffset + domain.length, ecs);

    return {
      query(kind) {
        let size = core.encode(domain.length, kind, ecs.length);
        if (size === -5 && automatic) {
          log("Stored ECS address is invalid; sending the query without ECS.");
          ecs = "";
          size = core.encode(domain.length, kind, 0);
        }
        if (size === -5) throw new Error("Invalid EDNS Client Subnet address");
        if (size <= 0) throw new Error("Invalid DNS question");
        return memory().slice(resultOffset, resultOffset + size);
      },
      decode(kind, bytes) {
        if (bytes.length < 12 || bytes.length > 65535) {
          throw new Error("Invalid DNS response length");
        }
        memory().set(bytes, packetOffset);
        const size = core.decode(domain.length, kind, bytes.length);
        if (size === 0) return { kind: "nodata" };
        if (size === -1) return { kind: "nxdomain" };
        if (size <= -4096) throw new Error("DNS response code " + (-4096 - size));
        if (size === -3) throw new Error("DNS question does not match");
        if (size === -4) throw new Error("Truncated DNS response");
        if (size < 0) throw new Error("Malformed DNS response");
        const result = JSON.parse(readAscii(memory().subarray(resultOffset, resultOffset + size)));
        return { kind: "answer", ...result };
      },
    };
  }

  function readHeader(headers, name) {
    const key = Object.keys(headers || {}).find(key => key.toLowerCase() === name);
    return key === undefined ? "" : String(headers[key]);
  }

  function decodeRelayBatch(data) {
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
    if (!(bytes instanceof Uint8Array)) throw new Error("Expected a binary DNS batch");
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const packets = [];
    let offset = 0;
    for (let index = 0; index < 2; index++) {
      if (offset + 6 > bytes.length) throw new Error("Incomplete DNS batch");
      const age = view.getUint32(offset);
      const length = view.getUint16(offset + 4);
      offset += 6;
      if ((length > 0 && length < 12) || offset + length > bytes.length) {
        throw new Error("Invalid DNS packet length");
      }
      packets.push({ age, body: bytes.subarray(offset, offset + length) });
      offset += length;
    }
    if (offset !== bytes.length) throw new Error("Trailing DNS batch bytes");
    return packets;
  }

  function createRelay(args) {
    const port = Number(args.relay_port);
    const upstream = args.doh?.trim();
    if (!/^\d+$/.test(args.relay_port || "") || port < 1 || port > 65535 ||
        !/^[a-f0-9]{32}$/.test(args.relay_key || "") ||
        !upstream || upstream.includes(",") ||
        (args.type || "dual").toLowerCase() !== "dual" ||
        (args.method || "post").toLowerCase() !== "post") {
      return null;
    }

    const media = "application/octet-stream";
    const requests = [];
    let settled = false;
    let failed = false;

    function fail(reason) {
      if (settled) return;
      settled = true;
      failed = true;
      if (args.relay_trace === "1") console.log("DOH_FALLBACK " + JSON.stringify({ reason }));
      for (const request of requests) request.callback("Loopback DoH request failed");
    }

    function receiveBatch(error, response, body) {
      if (settled) return;
      if (error || !response) {
        fail("relay-transport");
        return;
      }
      if (response.status !== 200) {
        fail("relay-http");
        return;
      }

      let packets;
      try {
        const type = readHeader(response.headers, "content-type").split(";")[0].trim().toLowerCase();
        if (type !== media) throw new Error("Unexpected DNS batch media type");
        packets = decodeRelayBatch(body);
      } catch {
        fail("relay-response");
        return;
      }
      if (packets.every(packet => packet.body.length === 0)) {
        fail("relay-upstream");
        return;
      }

      settled = true;
      if (args.relay_trace === "1") {
        const header = name => readHeader(response.headers, name);
        console.log("H2_RELAY " + JSON.stringify({
          session: header("x-relay-session"),
          port: header("x-relay-upstream-port"),
          streams: header("x-relay-streams"),
          overlap: header("x-relay-overlap"),
          maxStreams: header("x-relay-max-streams"),
          retry: header("x-relay-retry"),
        }));
      }
      for (let index = 0; index < packets.length; index++) {
        const packet = packets[index];
        if (packet.body.length) {
          requests[index].callback(null, {
            status: 200,
            headers: { "content-type": MEDIA_TYPE, Age: String(packet.age) },
          }, packet.body);
        } else {
          requests[index].callback("The upstream DNS question failed");
        }
      }
    }

    function dispatch() {
      const body = new Uint8Array(requests.reduce((size, request) => size + 2 + request.body.length, 0));
      const view = new DataView(body.buffer);
      let offset = 0;
      for (const request of requests) {
        view.setUint16(offset, request.body.length);
        body.set(request.body, offset + 2);
        offset += 2 + request.body.length;
      }

      const timeout = requests[0].timeout;
      // The settled flag handles late callbacks and timers in Surge JSC.
      setTimeout(() => fail("relay-timeout"), timeout * 1000);
      try {
        $httpClient.post({
          url: "http://127.0.0.1:" + port + "/dns-batch",
          policy: "DIRECT",
          headers: { "Content-Type": media, "X-Relay-Key": args.relay_key },
          body,
          timeout,
          "binary-mode": true,
          "auto-cookie": false,
          "auto-redirect": false,
        }, receiveBatch);
      } catch {
        fail("relay-transport");
      }
    }

    return {
      http: {
        post(options, callback) {
          if (options.url !== upstream || requests.length === 2 ||
              !(options.body instanceof Uint8Array) || options.body.length > 65535) {
            callback("Expected one A and AAAA query");
            return;
          }
          requests.push({ body: options.body, timeout: options.timeout, callback });
          if (requests.length === 2) dispatch();
        },
      },
      needsDirectRetry() {
        if (!settled && requests.length === 2) fail("relay-timeout");
        return failed;
      },
    };
  }

  function parseReply(codec, kind, error, response, data) {
    if (error || !response) throw new Error("HTTPS request failed");
    if (response.status !== 200) throw new Error("HTTP status " + response.status);
    const contentType = readHeader(response.headers, "content-type").split(";")[0].trim();
    if (contentType.toLowerCase() !== MEDIA_TYPE) throw new Error("Unexpected DoH media type");
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
    if (!(bytes instanceof Uint8Array)) throw new Error("Expected a binary DNS response");

    const result = codec.decode(kind, bytes);
    if (result.kind === "answer") {
      const age = readHeader(response.headers, "age").trim();
      if (/^\d+$/.test(age)) result.ttl = Math.max(0, result.ttl - Number(age));
    }
    return result;
  }

  function lookupFamily(codec, kind, options, log, http) {
    const packet = codec.query(kind);
    const family = kind === A ? "A" : "AAAA";
    return new Promise(resolve => {
      let remaining = options.upstreams.length;
      let settled = false;
      let negative;

      function finish(result) {
        if (settled) return;
        settled = true;
        resolve(result);
      }

      setTimeout(() => {
        if (settled) return;
        log(family + " lookup exceeded its time budget.");
        finish(negative || FAILURE);
      }, options.timeout * 1000 + 250);

      options.upstreams.forEach((url, index) => {
        const label = family + " upstream #" + (index + 1) + ": ";
        let handled = false;
        const callback = (error, response, data) => {
          if (handled || settled) return;
          handled = true;
          try {
            const result = parseReply(codec, kind, error, response, data);
            if (result.kind === "answer") {
              log(label + "received " + result.addresses.length + " address(es).");
              finish(result);
              return;
            }
            if (!negative || result.kind === "nodata") negative = result;
            log(label + result.kind.toUpperCase() + ".");
          } catch (error) {
            log(label + error.message + ".");
          }
          if (--remaining === 0) finish(negative || FAILURE);
        };

        const request = {
          url,
          headers: { Accept: MEDIA_TYPE },
          timeout: options.timeout,
          "binary-mode": true,
          "auto-redirect": false,
          "auto-cookie": false,
        };
        if (options.policy) request.policy = options.policy;
        if (options.method === "post") {
          request.headers["Content-Type"] = MEDIA_TYPE;
          request.body = packet;
        } else {
          request.url = httpGetUrl(url, packet);
        }

        try {
          http[options.method](request, callback);
        } catch (error) {
          callback(error);
        }
      });
    });
  }

  async function resolveDomain(args, log, http) {
    if (!args.doh) return {};
    const domain = $domain;
    if (!isAscii(domain) || domain.length > 254) throw new Error("Invalid DNS domain");
    const options = getOptions(args, domain);
    if (options.bootstrap) return {};

    let ecs = args.edns || "";
    const automatic = ecs.toLowerCase() === "auto";
    if (automatic) {
      try {
        const stored = $persistentStore.read("lastNetworkInfoEvent");
        const ip = stored && JSON.parse(stored).CN_IP;
        ecs = typeof ip === "string" ? ip.trim() : "";
      } catch {
        ecs = "";
      }
    } else if (["off", "0"].includes(ecs.toLowerCase())) {
      ecs = "";
    }

    const codec = createCodec(domain, ecs, automatic, log);
    const lookup = kind => lookupFamily(codec, kind, options, log, http);
    let results;
    if (options.parallel) {
      results = await Promise.all(options.types.map(lookup));
    } else {
      results = [];
      for (const kind of options.types) {
        const result = await lookup(kind);
        results.push(result);
        if (result.kind === "answer") break;
      }
    }

    const answers = results.filter(result => result.kind === "answer");
    if (answers.length) {
      const ttl = Math.min(options.ttl, ...answers.map(result => result.ttl));
      const addresses = answers.flatMap(result => result.addresses);
      return { addresses, ttl };
    }

    const failed = results.some(result => result.kind === "failure");
    const nonexistent = results.some(result => result.kind === "nxdomain");
    if (failed && !nonexistent && args.fallback === "1") {
      log("DoH resolution failed; falling back to Surge DNS.");
      return {};
    }
    return EMPTY;
  }

  async function resolve(args, log) {
    const relay = createRelay(args);
    if (relay) {
      const result = await resolveDomain({ ...args, fallback: "0" }, log, relay.http);
      if (!relay.needsDirectRetry()) return result;
    }
    return resolveDomain(args, log, $httpClient);
  }

  const args = readArguments();
  const log = message => {
    if (args.log === "1") console.log("[SCRIPT_DNS] " + message);
  };

  resolve(args, log).then(
    result => $done(result),
    error => {
      log(error.message + ".");
      $done(args.fallback === "1" ? {} : EMPTY);
    }
  );
})();
