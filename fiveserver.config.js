/**
 * Five Server (the engine behind the VS Code "Live Server" preview) config.
 *
 * WHY THIS FILE EXISTS:
 * The Flask backend appends one JSONL record to logs/api-access.jsonl on
 * every API request. Five Server's chokidar watcher watches the whole
 * workspace and broadcasts "reload" to the browser on any watched file
 * change, which produced an automatic reload loop:
 *
 *   page load -> API burst -> logs/api-access.jsonl written
 *     -> Five Server broadcasts "reload" -> browser reloads -> API burst -> ...
 *
 * Five Server does NOT read liveServer.settings.ignoreFiles from
 * .vscode/settings.json (verified empirically), so the ignore list must be
 * declared here (see five-server lib/misc.js getConfigFile: the workspace
 * fiveserver.config.js is loaded automatically).
 *
 * Only runtime-generated artifacts are excluded. The website sources
 * (website/index.html, website/script.js, website/style.css) remain watched,
 * so normal frontend editing still live-reloads.
 */
module.exports = {
  ignore: [
    /(^|\/)logs\//,                                        // API access log, Flask console logs, generated snapshots
    /\.jsonl$/,                                            // Falco alert log, incident log, AI analysis log
    /(^|\/)monitoring\/(alerts|incidents|analysis|aws)\//, // Module 4/5/6/7 runtime artifacts
    /(^|\/)security\/reports\//,                           // Trivy reports (written by authenticated scans)
    /(^|\/)\.git\//,                                       // version-control internals
    /(^|\/)\.vscode\//,
    /(^|\/)node_modules\//
  ]
};
