const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const directory = path.resolve(__dirname, "../Mihomo");
const outputName = "综合版.js";
const files = fs.readdirSync(directory, { withFileTypes: true })
  .filter(entry => entry.isFile() && entry.name.endsWith(".js") && entry.name !== outputName)
  .map(entry => entry.name)
  .sort();

// The existing scripts prepend rules, so run Final first and Telegram last.
const executionOrder = [
  ...files.filter(name => name === "Final.js"),
  ...files.filter(name => name !== "Final.js" && name !== "Telegram优化.js").reverse(),
  ...files.filter(name => name === "Telegram优化.js"),
];

const stages = executionOrder.map(name => {
  const filename = path.join(directory, name);
  const source = fs.readFileSync(filename, "utf8").replace(/^\uFEFF/, "").trimEnd();
  new vm.Script(source, { filename });
  return `  function (config, ...args) {
${source}
    if (typeof main !== "function") {
      throw new Error(${JSON.stringify(name + " must define main(config)")});
    }
    return main(config, ...args);
  }`;
});

const combined = `// Auto-generated from Mihomo/*.js. Edit the source scripts.
const Compatible_With_Bettbox = { ruleOptionsEnable: true };

const mihomoOverrides = [
${stages.join(",\n")}
];

function main(config, ...args) {
  for (const applyOverride of mihomoOverrides) {
    config = applyOverride(config, ...args) ?? config;
  }
  return config;
}
`;

new vm.Script(combined, { filename: outputName });
fs.writeFileSync(path.join(directory, outputName), combined);
