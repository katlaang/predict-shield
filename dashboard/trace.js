// Read-only case trace viewer. The token stays in memory for this page only.
(function () {
  "use strict";
  let token = "";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  async function api(path) {
    const response = await fetch(path, { headers: { Authorization: "Bearer " + token }, cache: "no-store" });
    if (response.status === 401) throw new Error("The token was not accepted.");
    if (!response.ok) throw new Error("Request failed with status " + response.status + ".");
    return response.json();
  }

  function verdict(ok) {
    return el("span", ok ? "ok" : "bad", ok ? "chain verified" : "chain broken");
  }

  async function loadCases() {
    token = $("token").value;
    $("status").textContent = "Loading…";
    try {
      const data = await api("/api/cases");
      const list = $("cases");
      list.replaceChildren();
      if (!data.cases.length) {
        $("detail").replaceChildren(el("p", "empty", "No cases recorded yet."));
      }
      data.cases.forEach((c) => {
        const item = el("li");
        item.tabIndex = 0;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", "false");
        item.append(el("div", "id", c.case_id));
        const meta = el("div", "meta");
        meta.append(verdict(c.verified), document.createTextNode(
          " · " + c.records + " records · " + (c.outcome || c.stage || "empty")));
        item.append(meta);
        const open = () => { selectCase(item, c.case_id); };
        item.addEventListener("click", open);
        item.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
        list.append(item);
      });
      $("status").textContent = data.cases.length + " cases";
    } catch (err) {
      $("status").textContent = err.message;
    }
  }

  async function selectCase(item, caseId) {
    document.querySelectorAll("#cases li").forEach((li) => li.setAttribute("aria-selected", "false"));
    item.setAttribute("aria-selected", "true");
    try {
      const trace = await api("/api/cases/" + encodeURIComponent(caseId));
      const detail = $("detail");
      detail.replaceChildren();
      detail.append(el("h2", null, trace.case_id));
      const summary = el("p", "meta");
      summary.append(verdict(trace.verified), document.createTextNode(
        " · " + (trace.closed ? "closed: " + trace.outcome : "open") + " · head " + trace.head_sha256.slice(0, 16)));
      detail.append(summary);
      if (!trace.verified) detail.append(el("p", "bad", "Verification: " + trace.verification));
      const timeline = el("ol", "timeline");
      trace.records.forEach((r) => {
        const li = el("li");
        li.append(el("div", "stage", r.sequence + ". " + r.stage));
        li.append(el("div", "meta", r.recorded_at + " · from " + r.source +
          (r.relies_on.length ? " · uses " + r.relies_on.map((h) => h.slice(0, 10)).join(", ") : "")));
        const headline = r.evidence.summary || r.evidence.outcome || r.evidence.action || "";
        if (headline) li.append(el("div", null, headline));
        const more = el("details");
        more.append(el("summary", null, "Evidence " + r.evidence_sha256.slice(0, 16)));
        more.append(el("pre", null, JSON.stringify(r.evidence, null, 2)));
        li.append(more);
        timeline.append(li);
      });
      detail.append(timeline);
    } catch (err) {
      $("status").textContent = err.message;
    }
  }

  $("load").addEventListener("click", loadCases);
  $("token").addEventListener("keydown", (e) => { if (e.key === "Enter") loadCases(); });
})();
