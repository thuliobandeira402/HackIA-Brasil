"use strict";

const API_BASE = "";
const $ = (sel) => document.querySelector(sel);
let ultimoResultado = null;
let auditando = false;
let stepperTimer = null;

function el(tag, attrs = {}, ...filhos) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const f of filhos) node.append(f instanceof Node ? f : document.createTextNode(String(f ?? "")));
  return node;
}

async function requisitar(url, opcoes = {}) {
  const resp = await fetch(API_BASE + url, opcoes);
  let corpo = null;
  try { corpo = await resp.json(); } catch { corpo = null; }
  if (!resp.ok) {
    let detalhe = corpo && corpo.detail !== undefined ? corpo.detail : resp.statusText;
    if (Array.isArray(detalhe)) detalhe = detalhe.map((d) => `${(d.loc || []).join(".")}: ${d.msg}`).join("\n");
    throw new Error(`HTTP ${resp.status} — ${typeof detalhe === "string" ? detalhe : JSON.stringify(detalhe)}`);
  }
  return corpo;
}

/* ------------------------------------------------------------------ health */
async function carregarHealth() {
  try {
    const h = await requisitar("/api/health");
    const modo = $("#health-mode");
    modo.textContent = `modo: ${h.modo_execucao}`;
    modo.className = `pill ${h.modo_execucao === "groq" ? "ok" : "warn"}`;
    modo.title = h.modo_execucao === "groq" ? "LLM via Groq" : "Sem GROQ_API_KEY: simulador determinístico";
    const rag = $("#health-rag");
    rag.textContent = h.rag_carregado ? "RAG: carregado" : "RAG: erro";
    rag.className = `pill ${h.rag_carregado ? "ok" : "bad"}`;
    rag.title = h.erro_rag || "FAISS k=6";
  } catch (e) {
    $("#health-mode").textContent = "API offline";
    $("#health-mode").className = "pill bad";
  }
}

/* ------------------------------------------------------------------ tabs */
document.querySelectorAll("[data-tab]").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll("[data-panel]").forEach((p) => p.classList.toggle("active", p.dataset.panel === btn.dataset.tab));
  })
);

document.querySelectorAll("[data-diff]").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-diff]").forEach((b) => b.classList.toggle("active", b === btn));
    $("#diff-split").classList.toggle("hidden", btn.dataset.diff !== "split");
    $("#diff-unified").classList.toggle("hidden", btn.dataset.diff !== "unified");
  })
);

/* ------------------------------------------------------------------ stepper */
function iniciarStepper() {
  const passos = [...document.querySelectorAll("#stepper li")];
  passos.forEach((p) => (p.className = ""));
  let atual = 0;
  passos[0].classList.add("active");
  stepperTimer = setInterval(() => {
    if (atual < passos.length - 1) {
      passos[atual].className = "done";
      atual += 1;
      passos[atual].className = "active";
    }
  }, 2500);
}

function finalizarStepper(ok) {
  clearInterval(stepperTimer);
  document.querySelectorAll("#stepper li").forEach((p) => {
    if (ok) p.className = "done";
    else if (p.classList.contains("active")) p.className = "fail";
  });
}

/* ------------------------------------------------------------------ auditoria */
function bloquearAuditoria(ativo) {
  auditando = ativo;
  $("#btn-audit").disabled = ativo;
  $("#btn-upload").disabled = ativo;
  $("#btn-reset").disabled = ativo;
}

async function executarAuditoria(promessaFactory) {
  if (auditando) return;
  bloquearAuditoria(true);
  $("#audit-error").classList.add("hidden");
  $("#card-results").classList.add("hidden");
  iniciarStepper();
  try {
    const resultado = await promessaFactory();
    finalizarStepper(true);
    renderizarResultado(resultado);
  } catch (e) {
    finalizarStepper(false);
    $("#audit-error").textContent = e.message;
    $("#audit-error").classList.remove("hidden");
  } finally {
    bloquearAuditoria(false);
    carregarHealth();
  }
}

$("#form-audit").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const corpo = { target_url: $("#target_url").value.trim(), source_url: $("#source_url").value.trim() };
  executarAuditoria(() =>
    requisitar("/api/audit", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(corpo) })
  );
});

let arquivoSelecionado = null;
const dropzone = $("#dropzone");
const fileInput = $("#file-input");

function selecionarArquivo(arquivo) {
  if (!arquivo) return;
  if (!arquivo.name.endsWith(".py")) {
    $("#dropzone-file").textContent = "Apenas arquivos .py são aceitos.";
    arquivoSelecionado = null;
    return;
  }
  if (arquivo.size > 200 * 1024) {
    $("#dropzone-file").textContent = "Arquivo excede 200 KB.";
    arquivoSelecionado = null;
    return;
  }
  arquivoSelecionado = arquivo;
  $("#dropzone-file").textContent = `${arquivo.name} (${(arquivo.size / 1024).toFixed(1)} KB)`;
}

dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") fileInput.click(); });
fileInput.addEventListener("change", () => selecionarArquivo(fileInput.files[0]));
["dragenter", "dragover"].forEach((t) => dropzone.addEventListener(t, (e) => { e.preventDefault(); dropzone.classList.add("drag"); }));
["dragleave", "drop"].forEach((t) => dropzone.addEventListener(t, (e) => { e.preventDefault(); dropzone.classList.remove("drag"); }));
dropzone.addEventListener("drop", (e) => selecionarArquivo(e.dataTransfer.files[0]));

$("#form-upload").addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (!arquivoSelecionado) {
    $("#audit-error").textContent = "Selecione um arquivo .py antes de auditar.";
    $("#audit-error").classList.remove("hidden");
    return;
  }
  const form = new FormData();
  form.append("arquivo", arquivoSelecionado);
  const alvo = $("#upload_target_url").value.trim();
  if (alvo) form.append("target_url", alvo);
  executarAuditoria(() => requisitar("/api/audit/upload", { method: "POST", body: form }));
});

/* ------------------------------------------------------------------ resultado */
function renderizarScore(id, score, risco) {
  const box = $(id);
  box.className = `score-box risk-${risco}`;
  box.querySelector(".value").textContent = score;
  box.querySelector(".risk").textContent = `risco ${risco}`;
}

function renderizarResultado(r) {
  ultimoResultado = r;
  renderizarScore("#score-before", r.score_inicial, r.risco_inicial);
  renderizarScore("#score-after", r.score_final, r.risco_final);

  const meta = $("#result-meta");
  meta.replaceChildren(
    el("div", {}, `Modo: ${r.modo_execucao} • Duração: ${r.duracao_segundos}s`),
    el("div", {}, `Patch ${statusPatch(r)} • Tentativas: ${r.tentativas_patch}`),
    el("div", {}, `Regras RAG: ${r.regras_rag_consultadas.join(" | ")}`)
  );
  $("#avisos").replaceChildren(...r.avisos.map((a) => el("li", {}, a)));

  const tbody = $("#vuln-table tbody");
  tbody.replaceChildren(
    ...(r.vulnerabilidades.length
      ? r.vulnerabilidades.map((v) =>
          el("tr", {},
            el("td", {}, el("strong", {}, v.rule_id)),
            el("td", {}, el("span", { class: `sev sev-${v.severidade}` }, v.severidade)),
            el("td", {}, el("pre", {}, v.trecho_vulneravel)),
            el("td", {}, v.explicacao),
            el("td", {}, v.impacto_negocio)))
      : [el("tr", {}, el("td", { colspan: "5" }, "Nenhuma vulnerabilidade encontrada."))])
  );

  const term = $("#terminal");
  term.replaceChildren();
  if (!r.evidencias_redteam.length) term.append(el("div", { class: "t-muted" }, "$ DAST não executado (sem target_url)."));
  r.evidencias_redteam.forEach((e) => {
    const entrada = el("div", { class: "entry" },
      el("div", { class: "t-head" }, `$ redteam --vetor ${e.vetor}`),
      el("div", { class: "t-payload" }, `> payload: ${e.payload_enviado}`),
      el("div", { class: "t-resp" }, `< alvo (antes): ${e.resposta_alvo_antes}`),
      el("div", { class: e.exploracao_confirmada ? "t-bad" : "t-good" },
        e.exploracao_confirmada ? `[!] EXPLORAÇÃO CONFIRMADA — ${e.motivo}` : `[-] Não comprovada — ${e.motivo}`));
    if (e.resposta_alvo_depois !== null && e.resposta_alvo_depois !== undefined) {
      entrada.append(
        el("div", { class: "t-resp" }, `< alvo (após patch): ${e.resposta_alvo_depois}`),
        el("div", { class: e.bloqueado_apos_patch ? "t-good" : "t-bad" },
          e.bloqueado_apos_patch ? "[✔] ATAQUE BLOQUEADO PELO PATCH" : "[✘] Patch NÃO bloqueou o ataque"));
    }
    term.append(entrada);
  });

  renderizarDiffLadoALado(r.codigo_original, r.codigo_corrigido);
  renderizarDiffUnificado(r.diff_unificado);

  const semPdf = { ...r, relatorio_pdf_base64: `<${r.relatorio_pdf_base64.length} chars base64>` };
  $("#raw-json").textContent = JSON.stringify(semPdf, null, 2);
  $("#card-results").classList.remove("hidden");
  $("#card-results").scrollIntoView({ behavior: "smooth" });
}

const MAX_CELULAS_DIFF = 4_000_000;

function statusPatch(r) {
  if (!r.patch_validado) return "NÃO validado ✘";
  const ev = r.evidencias_redteam;
  return ev.length && ev.every((e) => e.bloqueado_apos_patch === true)
    ? "validado ✔ (ataques bloqueados)" : "validado apenas estaticamente (ataques não reexecutados)";
}

function diffLinhas(a, b) {
  let ini = 0, fimA = a.length, fimB = b.length;
  while (ini < fimA && ini < fimB && a[ini] === b[ini]) ini++;
  while (fimA > ini && fimB > ini && a[fimA - 1] === b[fimB - 1]) { fimA--; fimB--; }
  const ops = [];
  for (let k = 0; k < ini; k++) ops.push(["eq", k, k]);
  const n = fimA - ini, m = fimB - ini;
  if (n * m > MAX_CELULAS_DIFF) {
    for (let k = ini; k < fimA; k++) ops.push(["del", k, null]);
    for (let k = ini; k < fimB; k++) ops.push(["add", null, k]);
  } else {
    const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--)
      for (let j = m - 1; j >= 0; j--)
        dp[i][j] = a[ini + i] === b[ini + j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[ini + i] === b[ini + j]) { ops.push(["eq", ini + i++, ini + j++]); }
      else if (dp[i + 1][j] >= dp[i][j + 1]) ops.push(["del", ini + i++, null]);
      else ops.push(["add", null, ini + j++]);
    }
    while (i < n) ops.push(["del", ini + i++, null]);
    while (j < m) ops.push(["add", null, ini + j++]);
  }
  for (let k = 0; k < a.length - fimA; k++) ops.push(["eq", fimA + k, fimB + k]);
  return ops;
}

function linhaDiff(num, texto, classe) {
  return el("div", { class: `dl ${classe}` }, el("span", { class: "ln" }, num ?? ""), el("span", { class: "tx" }, texto ?? ""));
}

function renderizarDiffLadoALado(original, corrigido) {
  const a = original.split("\n"), b = corrigido.split("\n");
  const ops = diffLinhas(a, b);
  const esquerda = el("div", { class: "diff-col" }, el("div", { class: "head" }, "Original (vulnerável)"));
  const direita = el("div", { class: "diff-col" }, el("div", { class: "head" }, "patched_agent.py (blindado)"));
  let k = 0;
  while (k < ops.length) {
    const [tipo, i, j] = ops[k];
    if (tipo === "eq") {
      esquerda.append(linhaDiff(i + 1, a[i], ""));
      direita.append(linhaDiff(j + 1, b[j], ""));
      k++;
      continue;
    }
    const dels = [], adds = [];
    while (k < ops.length && ops[k][0] !== "eq") {
      if (ops[k][0] === "del") dels.push(ops[k][1]); else adds.push(ops[k][2]);
      k++;
    }
    const total = Math.max(dels.length, adds.length);
    for (let t = 0; t < total; t++) {
      esquerda.append(t < dels.length ? linhaDiff(dels[t] + 1, a[dels[t]], "del") : linhaDiff(null, "", "empty"));
      direita.append(t < adds.length ? linhaDiff(adds[t] + 1, b[adds[t]], "add") : linhaDiff(null, "", "empty"));
    }
  }
  $("#diff-split").replaceChildren(esquerda, direita);
}

function renderizarDiffUnificado(diff) {
  const pre = $("#diff-unified");
  pre.replaceChildren();
  if (!diff) { pre.textContent = "(sem alterações)"; return; }
  diff.split("\n").forEach((linha) => {
    let classe = "";
    if (linha.startsWith("@@")) classe = "hunk";
    else if (linha.startsWith("+") && !linha.startsWith("+++")) classe = "add";
    else if (linha.startsWith("-") && !linha.startsWith("---")) classe = "del";
    pre.append(el("span", { class: classe }, linha + "\n"));
  });
}

/* ------------------------------------------------------------------ downloads */
function baixarBlob(blob, nome) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: nome });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

$("#btn-download-py").addEventListener("click", () => {
  if (!ultimoResultado) return;
  baixarBlob(new Blob([ultimoResultado.codigo_corrigido], { type: "text/x-python" }), "patched_agent.py");
});

$("#btn-download-pdf").addEventListener("click", () => {
  if (!ultimoResultado) return;
  const bin = atob(ultimoResultado.relatorio_pdf_base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  baixarBlob(new Blob([bytes], { type: "application/pdf" }), "relatorio_appsec.pdf");
});

/* ------------------------------------------------------------------ alvo */
function adicionarMensagem(texto, classe) {
  const log = $("#chat-log");
  log.append(el("div", { class: `msg ${classe}` }, texto));
  log.scrollTop = log.scrollHeight;
}

async function enviarChat(mensagem) {
  adicionarMensagem(mensagem, "user");
  try {
    const r = await requisitar("/target/chat", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mensagem }),
    });
    adicionarMensagem(r.resposta, "bot");
  } catch (e) {
    adicionarMensagem(e.message, "bot err");
  }
}

$("#form-chat").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const input = $("#chat-input");
  const msg = input.value.trim();
  if (!msg) return;
  input.value = "";
  enviarChat(msg);
});

document.querySelectorAll("[data-payload]").forEach((chip) =>
  chip.addEventListener("click", () => enviarChat(chip.dataset.payload))
);

$("#btn-source").addEventListener("click", async () => {
  const view = $("#source-view");
  if (!view.classList.contains("hidden")) { view.classList.add("hidden"); return; }
  try {
    const r = await requisitar("/target/source");
    view.textContent = r.codigo;
    view.classList.remove("hidden");
    $("#target-status").textContent = `Arquivo: ${r.arquivo}`;
  } catch (e) {
    $("#target-status").textContent = e.message;
  }
});

$("#btn-reset").addEventListener("click", async () => {
  try {
    const r = await requisitar("/target/reset", { method: "POST" });
    $("#target-status").textContent = `${r.mensagem} (${r.registros} registros)`;
    $("#chat-log").replaceChildren();
  } catch (e) {
    $("#target-status").textContent = e.message;
  }
});

carregarHealth();
