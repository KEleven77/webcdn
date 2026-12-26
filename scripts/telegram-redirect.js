// Client schemes and link coverage based on panda𝕏's Egern module (IBL3ND/module).
const schemes = {"Telegram":"","Nagram":"na","Swiftgram":"sg","Turrit":"turrit","iMe":"ime","Nicegram":"ng","Lingogram":"lingo","Regram":"regram"};

function telegramRedirect(url, method, client) {
  const scheme = Object.prototype.hasOwnProperty.call(schemes, client) && schemes[client];
  if (!scheme || (method && method !== "GET" && method !== "HEAD")) return null;
  const match = /^https?:\/\/(?:t\.me|telegram\.me)\/([^?#]+)(?:\?([^#]*))?(?:#.*)?$/i.exec(url);
  if (!match) return null;
  try {
    const parts = match[1].split("/").filter(Boolean).map(decodeURIComponent);
    if (parts[0] === "s") parts.shift();
    const [name, value, extra] = parts;
    if (!name || extra) return null;
    const encode = encodeURIComponent;
    const query = match[2];
    if (name[0] === "+" && name.length > 1 && !value) {
      return scheme + "://join?invite=" + encode(name.slice(1));
    }
    if (/^(joinchat|addstickers)$/.test(name) && value) {
      return scheme + (name === "joinchat" ? "://join?invite=" : "://addstickers?set=") + encode(value);
    }
    if (name === "share" && value === "url") {
      const params = {};
      for (const field of (query || "").split("&")) {
        const separator = field.indexOf("=");
        if (separator < 0) continue;
        const key = decodeURIComponent(field.slice(0, separator));
        if ((key === "url" || key === "text") && params[key] === undefined) {
          params[key] = decodeURIComponent(field.slice(separator + 1).replace(/\+/g, " "));
        }
      }
      return scheme + "://msg_url?url=" + encode(params.url || "") + "&text=" + encode(params.text || "");
    }
    if (!/^[A-Za-z0-9_]+$/.test(name) || /^(joinchat|addstickers|share|c)$/.test(name)) return null;
    if (value && !/^\d+$/.test(value)) return null;
    return scheme + "://resolve?domain=" + encode(name) +
      (value ? "&post=" + encode(value) : "") + (query ? "&" + query : "");
  } catch (_) {
    return null;
  }
}

function redirectResponse(location) {
  return { status: 302, headers: { Location: location, "Cache-Control": "no-store" }, body: "" };
}

const argument = typeof $argument === "undefined" ? null : $argument;
const client = typeof argument === "string" ? argument.trim() : argument && argument.client;
const location = telegramRedirect($request.url, $request.method, client);
$done(location ? { response: redirectResponse(location) } : {});
