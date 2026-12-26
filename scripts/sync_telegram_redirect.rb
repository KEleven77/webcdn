require "yaml"
require "json"

upstream = YAML.safe_load(File.read(ARGV.fetch(0)))
script = File.read(ARGV.fetch(1), encoding: "UTF-8")
client = upstream.fetch("env_schema").fetch("CLIENT")
options = client.fetch("options")
default = client.fetch("default_value")
unless options.is_a?(Array) && options.all? { |name| name.is_a?(String) && name.match?(/\A[A-Za-z0-9_-]+\z/) } &&
       options.uniq == options && options.include?(default)
  abort "Unsupported upstream client options"
end

request = upstream.fetch("scriptings").fetch(0).fetch("http_request")
pattern = request.fetch("match")
expected_pattern = '^https?://(t\.me|telegram\.me)/.+'
abort "Review changed upstream request scope" unless pattern == expected_pattern &&
  upstream.fetch("mitm").fetch("hostnames").sort == %w[t.me telegram.me] &&
  upstream.fetch("scriptings").size == 1 &&
  request.fetch("script_url") == "https://raw.githubusercontent.com/IBL3ND/module/refs/heads/main/TgRedirect.js"

entry = /^export default async function\s*\(ctx\)\s*\{/
abort "Unsupported upstream script entry point" unless script.scan(entry).size == 1
core = "// Upstream: https://github.com/IBL3ND/module/blob/main/TgRedirect.js\n" +
  script.sub(entry, "async function upstreamRedirect(ctx) {").rstrip + "\n"
fallback = JSON.generate(default)
allowed = JSON.generate(options)
bridge = <<~JS

  function selectClient(value) {
    const client = typeof value === "string" ? value.trim() : "";
    return #{allowed}.includes(client) ? client : #{fallback};
  }
JS
legacy = core + bridge + <<~JS

  const argument = typeof $argument === "undefined" ? null : $argument;
  const client = selectClient(typeof argument === "string" ? argument : argument && argument.client);
  const supportedMethod = method => !method || method === "GET" || method === "HEAD";
  const result = supportedMethod($request.method)
    ? upstreamRedirect({ request: $request, env: { CLIENT: client }, respond: response => ({ response }) })
    : Promise.resolve(null);
  result.then(result => $done(result || {}), () => $done({}));
JS
native = core + bridge + <<~JS

  export default async function (ctx) {
    if (ctx.request.method && !["GET", "HEAD"].includes(ctx.request.method)) return null;
    try {
      return await upstreamRedirect({
        request: ctx.request,
        env: { CLIENT: selectClient(ctx.args.client) },
        respond: response => reka.respond(response),
      });
    } catch (_) {
      return null;
    }
  }
JS

surge_path = "Surge/Telegram跳转.sgmodule"
loon_path = "Loon/Telegram跳转.lpx"
reka_path = "Reka/Telegram跳转.rkmod"
surge = File.read(surge_path).sub(/^#!arguments=client:.*$/, "#!arguments=client:#{default}")
  .sub(/^#!arguments-desc=.*$/, "#!arguments-desc=可用客户端：#{options.join("、")}")
ordered = [default] + options.reject { |name| name == default }
loon = File.read(loon_path).sub(/^client = select,.*$/, "client = select,#{ordered.map { |name| JSON.generate(name) }.join(",")},tag=Telegram 客户端")
reka = File.read(reka_path).sub(/^(    default: ).*$/) { "#{$1}#{default}" }
  .sub(/^(    options: ).*$/) { "#{$1}#{JSON.generate(options)}" }
reka_header, marker, = reka.partition("    code: |\n")
abort "Missing Reka script block" if marker.empty?
reka = reka_header + marker + native.lines.map { |line| line.strip.empty? ? "\n" : "      #{line}" }.join
File.write(surge_path, surge)
File.write(loon_path, loon)
File.write(reka_path, reka)
File.write("scripts/telegram-redirect.js", legacy)
