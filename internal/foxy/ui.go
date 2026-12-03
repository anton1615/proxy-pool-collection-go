package foxy

// uiHTML is the single-page view of /ui-state.
const uiHTML = `<!doctype html><meta charset="utf-8">
<title>foxyvpn pool</title>
<style>body{font:14px system-ui;margin:2rem}table{border-collapse:collapse}td,th{padding:.3rem .8rem;border-bottom:1px solid #ddd;text-align:left}</style>
<h1>foxyvpn pool</h1>
<p id="acct">loading…</p>
<table><thead><tr><th>uid<th>port<th>country<th>accounts<th>alive<th>accepting</thead><tbody id="rows"></tbody></table>
<script>
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[c]));
async function tick() {
  const s = await (await fetch("ui-state")).json();
  const a = s.accounts || {};
  document.getElementById("acct").textContent =
    "free " + a.free + " · assigned " + a.assigned + " · dead " + a.dead + " · quarantined " + a.quarantined;
  document.getElementById("rows").innerHTML = (s.instances || []).map(i =>
    "<tr><td>" + esc(i.uid) + "<td>" + esc(i.port) + "<td>" + esc(i.country) +
    "<td>" + esc(i.accounts) + "<td>" + esc(i.parked ? "parked" : i.backend_alive) + "<td>" + esc(i.accepting) + "</tr>").join("");
}
tick(); setInterval(tick, 5000);
</script>`
