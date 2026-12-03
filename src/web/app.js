"use strict";

const state = {
  activeJobId: null,
  pollTimer: null,
  selectedDatasetId: null,
  templateSets: {},
  options: null,
};

const byId = (id) => document.getElementById(id);
const numberFormatter = new Intl.NumberFormat();

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    ...options,
    headers: {
      ...(options.headers || {}),
    },
  });
  const contentType = response.headers.get("content-type") || "";
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    if (contentType.includes("application/json")) {
      const body = await response.json();
      message = body.error || message;
    }
    throw new Error(message);
  }
  if (contentType.includes("application/json")) return response.json();
  return response;
}

function optionNode(value, label) {
  const option = document.createElement("option");
  option.value = value;
  option.textContent = label;
  return option;
}

function makeChoice(value, label, type, groupName, description = "") {
  const wrapper = document.createElement("label");
  wrapper.className = `choice-card ${groupName === "attack_families" ? "attack" : ""}`;
  if (description) wrapper.title = description;
  const input = document.createElement("input");
  input.type = "checkbox";
  input.name = groupName;
  input.value = value;
  input.checked = true;
  input.addEventListener("change", updateChoiceCounts);
  const text = document.createElement("span");
  text.textContent = label;
  wrapper.append(input, text);
  return wrapper;
}

function selectedValues(select) {
  return Array.from(select.selectedOptions, (option) => option.value);
}

function checkedValues(groupName) {
  return Array.from(
    document.querySelectorAll(`input[name="${groupName}"]:checked`),
    (input) => input.value,
  );
}

function updateChoiceCounts() {
  byId("applicationCount").textContent =
    `${checkedValues("benign_applications").length} selected`;
  byId("attackCount").textContent =
    `${checkedValues("attack_families").length} selected`;
}

function renderApplicationChoices(applications) {
  const container = byId("applicationChoices");
  const previouslySelected = new Set(checkedValues("benign_applications"));
  const hadPreviousChoices = container.children.length > 0;
  const isHome = byId("simulationMode").value === "home_wifi";
  container.replaceChildren();
  for (const application of applications) {
    const label = isHome
      ? application.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase())
      : application === "tcp"
        ? "TCP status"
        : application.toUpperCase();
    const description = isHome
      ? state.options.home_wifi.benign_applications[application]
      : "";
    const choice = makeChoice(
      application,
      label,
      "checkbox",
      "benign_applications",
      description,
    );
    const input = choice.querySelector("input");
    input.checked = !hadPreviousChoices || previouslySelected.has(application);
    container.append(choice);
  }
  if (
    hadPreviousChoices &&
    !checkedValues("benign_applications").length
  ) {
    for (const input of container.querySelectorAll("input")) input.checked = true;
  }
  updateChoiceCounts();
}

function renderAttackChoices(attackFamilies) {
  const attacks = byId("attackChoices");
  const previouslySelected = new Set(checkedValues("attack_families"));
  const hadPreviousChoices = attacks.children.length > 0;
  attacks.replaceChildren();
  for (const family of attackFamilies) {
    const choice = makeChoice(
      family,
      family.replaceAll("_", " "),
      "checkbox",
      "attack_families",
      "Synthetic traffic pattern; not a real-world attack implementation.",
    );
    choice.querySelector("input").checked =
      !hadPreviousChoices || previouslySelected.has(family);
    attacks.append(choice);
  }
  updateChoiceCounts();
}

function configureModeOptions() {
  const data = state.options;
  const mode = byId("simulationMode").value;
  byId("homeDeviceConfiguration").hidden = mode !== "home_wifi";
  const topologySelect = byId("topologyIds");
  const profileSelect = byId("trafficProfileIds");
  topologySelect.replaceChildren();
  profileSelect.replaceChildren();
  const templateSelect = byId("templateSetId");
  templateSelect.replaceChildren();
  let benignApplications;
  let attackFamilies;
  if (mode === "home_wifi") {
    const home = data.home_wifi;
    for (const topology of home.household_profiles) {
      topologySelect.append(
        optionNode(
          topology.id,
          `${topology.display_name} · ${topology.device_count} devices`,
        ),
      );
    }
    for (const profile of home.traffic_profiles) {
      profileSelect.append(
        optionNode(
          profile.id,
          `${profile.display_name} · ${Math.round(profile.benign_ratio * 100)}% benign`,
        ),
      );
    }
    templateSelect.append(
      optionNode(home.template_set_id, "Home synthetic template set v1"),
    );
    templateSelect.value = home.template_set_id;
    state.templateSets = {
      [home.template_set_id]: Object.keys(home.benign_applications),
    };
    benignApplications = Object.keys(home.benign_applications);
    attackFamilies = home.attack_families;
    byId("topologyLabel").textContent = "Household profiles";
    byId("trafficProfileLabel").textContent = "Home traffic profiles";
  } else {
    for (const topology of data.topologies) {
      topologySelect.append(
        optionNode(
          topology.id,
          `${topology.id} · ${topology.client_count} clients · ${topology.service_count} services`,
        ),
      );
    }
    for (const profile of data.traffic_profiles) {
      profileSelect.append(
        optionNode(
          profile.id,
          `${profile.id} · ${Math.round(profile.benign_ratio * 100)}% benign · default template ${profile.template_set}`,
        ),
      );
    }
    state.templateSets = data.template_sets;
    for (const templateId of Object.keys(data.template_sets).sort()) {
      templateSelect.append(optionNode(templateId, `Template ${templateId}`));
    }
    benignApplications = state.templateSets[templateSelect.value] || [];
    attackFamilies = data.attack_families;
    byId("topologyLabel").textContent = "Topology groups";
    byId("trafficProfileLabel").textContent = "Traffic profiles";
  }
  if (topologySelect.options.length) topologySelect.options[0].selected = true;
  if (profileSelect.options.length) profileSelect.options[0].selected = true;
  if (mode === "home_wifi") renderHomeDeviceCounts(false);

  renderApplicationChoices(benignApplications);
  renderAttackChoices(attackFamilies);
  byId("packetLimit").max = String(data.limits.maximum_packet_limit);
  byId("runs").max = String(data.limits.maximum_runs);
  byId("packetLimit").min = String(data.limits.minimum_packet_limit);
  refreshHomeApplicationChoices();
}

function readHomeDeviceCounts() {
  const counts = {};
  for (const input of byId("homeDeviceCounts").querySelectorAll("input")) {
    counts[input.name] = Number(input.value);
  }
  return counts;
}

function renderHomeDeviceCounts(preserve = true) {
  const container = byId("homeDeviceCounts");
  const previous = preserve ? readHomeDeviceCounts() : {};
  const home = state.options.home_wifi;
  const topology = home.household_profiles.find(
    (item) => item.id === byId("topologyIds").value,
  );
  container.replaceChildren();
  if (!topology) return;
  for (const type of home.device_types) {
    const wrapper = document.createElement("label");
    wrapper.className = "device-count";
    const name = document.createElement("span");
    name.textContent = type.display_name;
    const input = document.createElement("input");
    input.type = "number";
    input.name = type.id;
    input.min = "0";
    input.max = "8";
    input.step = "1";
    input.value = String(
      Object.hasOwn(previous, type.id)
        ? previous[type.id]
        : topology.device_counts[type.id] || 0,
    );
    input.setAttribute("aria-label", `${type.display_name} count`);
    input.addEventListener("change", refreshHomeApplicationChoices);
    wrapper.append(name, input);
    container.append(wrapper);
  }
}

function refreshHomeApplicationChoices() {
  if (byId("simulationMode").value !== "home_wifi" || !state.options) return;
  const home = state.options.home_wifi;
  const selectedTopologies = selectedValues(byId("topologyIds"));
  const selectedProfiles = selectedValues(byId("trafficProfileIds"));
  const topologyOptions = home.household_profiles.filter((item) =>
    selectedTopologies.includes(item.id),
  );
  const profileOptions = home.traffic_profiles.filter((item) =>
    selectedProfiles.includes(item.id),
  );
  if (!topologyOptions.length || !profileOptions.length) {
    renderApplicationChoices([]);
    return;
  }
  const customCounts = readHomeDeviceCounts();
  const supportedForTopology = (topology) => {
    const counts = { ...topology.device_counts, ...customCounts };
    const activeTypes = new Set(
      Object.entries(counts)
        .filter(([, count]) => count > 0)
        .map(([deviceType]) => deviceType),
    );
    return new Set(
      home.device_types
        .filter((deviceType) => activeTypes.has(deviceType.id))
        .flatMap((deviceType) => deviceType.activities),
    );
  };
  const supportedSets = topologyOptions.map(supportedForTopology);
  const supported = new Set(supportedSets[0]);
  for (const applicationSet of supportedSets.slice(1)) {
    for (const application of supported) {
      if (!applicationSet.has(application)) {
        supported.delete(application);
      }
    }
  }
  const available = Object.keys(home.benign_applications).filter(
    (application) =>
      supported.has(application) &&
      profileOptions.every((profile) =>
        Object.hasOwn(profile.benign_weights, application),
      ),
  );
  renderApplicationChoices(available);
}

async function loadOptions() {
  state.options = await api("/api/options");
  configureModeOptions();
  byId("simulationMode").addEventListener("change", configureModeOptions);
  byId("templateSetId").addEventListener("change", () => {
    if (byId("simulationMode").value === "standard") {
      renderApplicationChoices(state.templateSets[byId("templateSetId").value] || []);
    }
  });
  byId("topologyIds").addEventListener("change", () => {
    if (byId("simulationMode").value === "home_wifi") {
      renderHomeDeviceCounts(false);
    }
    refreshHomeApplicationChoices();
  });
  byId("trafficProfileIds").addEventListener("change", refreshHomeApplicationChoices);
}

function setFormError(message) {
  const target = byId("formError");
  target.textContent = message;
  target.hidden = !message;
}

function renderJob(job) {
  if (!job) return;
  state.activeJobId = job.job_id || job.dataset_id || state.activeJobId;
  const status = job.status || "queued";
  byId("jobSubtitle").textContent =
    status === "running" || status === "queued"
      ? `${status === "queued" ? "Queued" : "Running"} · ${job.dataset_id || job.job_id}`
      : status === "completed"
        ? "Simulation completed"
        : status === "failed"
          ? "Simulation failed"
          : "No active simulation";
  byId("jobPhase").textContent = job.phase || status;
  const percent = Number(job.progress || 0);
  byId("progressPercent").textContent = `${percent}%`;
  byId("progressBar").style.width = `${Math.max(0, Math.min(100, percent))}%`;
  byId("progressBar").classList.toggle("failed", status === "failed");
  byId("runProgress").textContent =
    `${job.completed_runs || 0} / ${job.total_runs || 0} runs`;
  byId("currentRun").textContent = job.current_run || "";
  byId("statActive").textContent =
    status === "running" || status === "queued"
      ? "Running"
      : status === "failed"
        ? "Failed"
        : status === "completed"
          ? "Complete"
          : "Idle";
  byId("activeDescription").textContent =
    status === "running" || status === "queued"
      ? `${job.completed_runs || 0} of ${job.total_runs || 0} runs`
      : status === "failed"
        ? "Review the execution log"
        : status === "completed"
          ? "Artifacts validated"
          : "Ready for a new run";
  const icon = document.querySelector(".job-status-icon");
  icon.classList.toggle("running", status === "running" || status === "queued");
  icon.classList.toggle("complete", status === "completed");
  icon.classList.toggle("failed", status === "failed");
  byId("startButton").disabled = status === "running" || status === "queued";

  const result = byId("jobResult");
  const outputPath = job.dataset_path || job.dataset_id;
  const expectedPacketCount =
    Number(job.configuration?.runs) * Number(job.configuration?.packet_limit);
  const actualPacketCount = Number(job.total_packets);
  const packetCountMismatch =
    status === "completed" &&
    (!Number.isInteger(actualPacketCount) ||
      !Number.isInteger(expectedPacketCount) ||
      actualPacketCount !== expectedPacketCount);
  if (status === "completed") {
    result.className = packetCountMismatch ? "job-result error" : "job-result";
    result.textContent = packetCountMismatch
      ? `Packet count mismatch · generated ${job.total_packets ?? "unknown"}, expected ${Number.isFinite(expectedPacketCount) ? expectedPacketCount : "unknown"}`
      : `Dataset ready · ${actualPacketCount} packets · ${outputPath}`;
    result.hidden = false;
  } else if (status === "failed") {
    result.className = "job-result error";
    result.textContent = job.error || "Generation failed. See activity log.";
    result.hidden = false;
  } else {
    result.hidden = true;
  }
  renderLogs(job.logs || []);
}

function renderLogs(logs) {
  const container = byId("jobLogs");
  container.replaceChildren();
  byId("logCount").textContent = String(logs.length);
  if (!logs.length) {
    const empty = document.createElement("div");
    empty.className = "empty-logs";
    empty.textContent = "Simulation output will appear here.";
    container.append(empty);
    return;
  }
  for (const log of logs.slice(-40)) {
    const row = document.createElement("div");
    row.className = `log-entry ${log.level === "error" ? "error" : ""}`;
    const timestamp = document.createElement("span");
    timestamp.className = "log-time";
    timestamp.textContent = new Date(log.timestamp).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const message = document.createElement("span");
    message.textContent = log.message;
    row.append(timestamp, message);
    container.append(row);
  }
  container.scrollTop = container.scrollHeight;
}

async function pollJob(jobId) {
  try {
    const job = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
    renderJob(job);
    if (job.status === "queued" || job.status === "running") {
      state.pollTimer = window.setTimeout(() => pollJob(jobId), 1000);
      return;
    }
    state.activeJobId = null;
    await refreshDashboard();
  } catch (error) {
    setFormError(`Could not refresh job status: ${error.message}`);
    if (state.activeJobId === jobId) {
      state.pollTimer = window.setTimeout(() => {
        state.pollTimer = null;
        pollJob(jobId);
      }, 2000);
    }
  }
}

function makeCell(text, className = "") {
  const cell = document.createElement("td");
  if (className) cell.className = className;
  cell.textContent = text;
  return cell;
}

function statusBadge(status) {
  const badge = document.createElement("span");
  badge.className = `status-tag ${status}`;
  badge.textContent = status;
  return badge;
}

function renderDatasets(datasets) {
  const tbody = byId("datasetRows");
  tbody.replaceChildren();
  byId("datasetSubtitle").textContent = `${datasets.length} versioned output bundle${datasets.length === 1 ? "" : "s"}`;
  if (!datasets.length) {
    const row = document.createElement("tr");
    const cell = makeCell("No datasets generated yet. Start a simulation to create one.", "table-empty");
    cell.colSpan = 6;
    row.append(cell);
    tbody.append(row);
    return;
  }
  for (const dataset of datasets) {
    const row = document.createElement("tr");
    row.append(makeCell(dataset.dataset_id, "dataset-name"));
    const status = document.createElement("td");
    status.append(statusBadge(dataset.status));
    row.append(status);
    row.append(makeCell(numberFormatter.format(dataset.runs || 0)));
    row.append(makeCell(numberFormatter.format(dataset.total_packets || 0)));
    row.append(makeCell(formatDate(dataset.created_at)));
    const actions = document.createElement("td");
    const inspect = document.createElement("button");
    inspect.className = "table-action";
    inspect.type = "button";
    inspect.textContent = "Inspect";
    inspect.addEventListener("click", () => showDataset(dataset.dataset_id));
    actions.append(inspect);
    if (dataset.downloadable) {
      const exportLink = document.createElement("a");
      exportLink.className = "table-action";
      exportLink.href = `/api/datasets/${encodeURIComponent(dataset.dataset_id)}/export.zip`;
      exportLink.textContent = "Export";
      actions.append(exportLink);
    }
    row.append(actions);
    tbody.append(row);
  }
}

function renderRecentRuns(runs) {
  const tbody = byId("recentRunRows");
  tbody.replaceChildren();
  if (!runs.length) {
    const row = document.createElement("tr");
    const cell = makeCell("No completed runs yet.", "table-empty");
    cell.colSpan = 6;
    row.append(cell);
    tbody.append(row);
    return;
  }
  for (const run of runs) {
    const row = document.createElement("tr");
    row.append(makeCell(run.run_id, "dataset-name"));
    row.append(makeCell(run.topology_id || "—"));
    row.append(makeCell(run.traffic_profile_id || "—"));
    row.append(makeCell(numberFormatter.format(run.seed || 0)));
    row.append(makeCell(numberFormatter.format(run.packet_count || 0)));
    row.append(makeCell(numberFormatter.format(run.flow_count || 0)));
    tbody.append(row);
  }
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

async function showDataset(datasetId) {
  try {
    const detail = await api(`/api/datasets/${encodeURIComponent(datasetId)}`);
    const manifest = detail.manifest;
    const integrity = detail.integrity || { status: "not_checked", errors: [] };
    const bundleVerified = integrity.status === "verified";
    const panel = byId("datasetDetail");
    panel.replaceChildren();
    const head = document.createElement("div");
    head.className = "detail-head";
    const identity = document.createElement("div");
    const title = document.createElement("h3");
    title.textContent = manifest.dataset_id;
    const description = document.createElement("p");
    description.textContent =
      `Status: ${manifest.status} · ${manifest.configuration?.runs || 0} requested run(s) · ${manifest.total_packets || 0} packets`;
    identity.append(title, description);
    const actions = document.createElement("div");
    actions.className = "detail-actions";
    if (manifest.status === "completed" && bundleVerified) {
      const exportLink = document.createElement("a");
      exportLink.className = "button button-primary button-small";
      exportLink.href = `/api/datasets/${encodeURIComponent(datasetId)}/export.zip`;
      exportLink.textContent = "Download dataset ZIP";
      actions.append(exportLink);
    }
    const close = document.createElement("button");
    close.className = "button button-secondary button-small";
    close.type = "button";
    close.textContent = "Close";
    close.addEventListener("click", () => { panel.hidden = true; });
    actions.append(close);
    head.append(identity, actions);
    panel.append(head);

    const stats = document.createElement("div");
    stats.className = "detail-stats";
    const statValues = [
      `Bundle integrity: ${integrity.status}${integrity.errors?.length ? ` · ${integrity.errors.join("; ")}` : ""}`,
      `Classes: ${Object.entries(manifest.class_counts || {}).map(([name, count]) => `${name} ${count}`).join(" · ") || "pending"}`,
      `Attack patterns: ${Object.entries(manifest.attack_family_packet_counts || {}).map(([name, count]) => `${name} ${count}`).join(" · ") || "pending"}`,
      `Manifest: ${manifest.schema_version || "—"}`,
    ];
    for (const value of statValues) {
      const item = document.createElement("span");
      item.className = "detail-stat";
      item.textContent = value;
      stats.append(item);
    }
    panel.append(stats);

    if (manifest.error) {
      const failure = document.createElement("p");
      failure.className = "job-result error";
      failure.textContent = `Generation error: ${manifest.error}`;
      panel.append(failure);
    }

    const config = manifest.configuration || {};
    const configuration = document.createElement("p");
    configuration.className = "detail-configuration";
    configuration.textContent =
      `Configuration used: topologies ${(config.topology_ids || []).join(", ") || "—"} · profiles ${(config.traffic_profile_ids || []).join(", ") || "—"} · template set ${config.template_set_id || "—"} · applications ${(config.benign_applications || []).join(", ") || "—"} · synthetic patterns ${(config.attack_families || []).join(", ") || "—"} · seed ${config.seed ?? "—"} · ${config.runs ?? "—"} run(s) × ${config.packet_limit ?? "—"} packets`;
    panel.append(configuration);

    const runInspection = document.createElement("div");
    runInspection.className = "run-inspection";
    for (const run of manifest.runs || []) {
      const card = document.createElement("article");
      card.className = "run-card";
      const runTitle = document.createElement("h4");
      runTitle.textContent =
        `${run.run_id} · ${run.topology_id} / ${run.traffic_profile_id} · seed ${run.seed}`;
      const classes = document.createElement("p");
      classes.textContent =
        `Packet classes: ${Object.entries(run.class_counts || {}).map(([name, count]) => `${name} ${count}`).join(" · ")}`;
      const representationRows = document.createElement("p");
      representationRows.textContent =
        `Representation rows: ${Object.entries(run.representation_rows || {}).map(([name, count]) => `${name} ${numberFormatter.format(count)}`).join(" · ")}`;
      card.append(runTitle, classes, representationRows);
      runInspection.append(card);
    }
    if (runInspection.children.length) panel.append(runInspection);

    const fileList = document.createElement("div");
    fileList.className = "file-list";
    for (const file of detail.files || []) {
      const row = document.createElement("div");
      row.className = "file-row";
      const link = document.createElement("a");
      link.textContent = file.path;
      link.title = `${file.path} · SHA-256 ${file.sha256 || "not finalized"}`;
      if (manifest.status === "completed" && bundleVerified) {
        link.href = `/api/datasets/${encodeURIComponent(datasetId)}/download?path=${encodeURIComponent(file.path)}`;
      } else {
        link.removeAttribute("href");
        link.setAttribute("aria-disabled", "true");
      }
      const size = document.createElement("span");
      size.textContent = `${numberFormatter.format(file.size_bytes)} B`;
      row.append(link, size);
      fileList.append(row);
    }
    if (!fileList.children.length) {
      const empty = document.createElement("p");
      empty.className = "subheading";
      empty.textContent = "No completed artifact files are available yet.";
      panel.append(empty);
    } else {
      panel.append(fileList);
    }
    panel.hidden = false;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    state.selectedDatasetId = datasetId;
  } catch (error) {
    setFormError(error.message);
  }
}

async function refreshDashboard() {
  const data = await api("/api/dashboard");
  byId("statSimulations").textContent = numberFormatter.format(data.totals.simulations);
  byId("statPackets").textContent = numberFormatter.format(data.totals.generated_packets);
  byId("statDatasets").textContent = numberFormatter.format(data.totals.datasets);
  renderDatasets(data.datasets);
  renderRecentRuns(data.recent_runs);
  if (data.active_job) {
    renderJob(data.active_job);
    state.activeJobId = data.active_job.job_id;
    if (!state.pollTimer) {
      state.pollTimer = window.setTimeout(() => {
        state.pollTimer = null;
        pollJob(data.active_job.job_id);
      }, 500);
    }
  } else if (!state.activeJobId) {
    byId("statActive").textContent = "Idle";
    byId("activeDescription").textContent = "Ready for a new run";
    byId("startButton").disabled = false;
  }
}

async function submitSimulation(event) {
  event.preventDefault();
  setFormError("");
  const topologyIds = selectedValues(byId("topologyIds"));
  const trafficProfileIds = selectedValues(byId("trafficProfileIds"));
  const payload = {
    mode: byId("simulationMode").value,
    topology_ids: topologyIds,
    traffic_profile_ids: trafficProfileIds,
    template_set_id: byId("templateSetId").value,
    benign_applications: checkedValues("benign_applications"),
    attack_families: checkedValues("attack_families"),
    seed: Number(byId("seed").value),
    runs: Number(byId("runs").value),
    packet_limit: Number(byId("packetLimit").value),
  };
  if (payload.mode === "home_wifi") {
    payload.device_counts = readHomeDeviceCounts();
  }
  if (!topologyIds.length || !trafficProfileIds.length) {
    setFormError("Select at least one topology group and traffic profile.");
    return;
  }
  if (topologyIds.length * trafficProfileIds.length > payload.runs) {
    setFormError("Increase the run count to cover every selected topology/profile pairing.");
    return;
  }
  if (!payload.benign_applications.length || !payload.attack_families.length) {
    setFormError("Select at least one benign application and one synthetic attack pattern.");
    return;
  }
  if (
    payload.mode === "home_wifi" &&
    (Object.values(payload.device_counts).reduce((total, count) => total + count, 0) < 1 ||
      Object.values(payload.device_counts).reduce((total, count) => total + count, 0) > 16)
  ) {
    setFormError("Home Wi-Fi configurations need between 1 and 16 household devices.");
    return;
  }
  const button = byId("startButton");
  button.disabled = true;
  button.textContent = "Starting…";
  try {
    const job = await api("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderJob(job);
    state.activeJobId = job.job_id;
    if (state.pollTimer) window.clearTimeout(state.pollTimer);
    state.pollTimer = window.setTimeout(() => {
      state.pollTimer = null;
      pollJob(job.job_id);
    }, 350);
    try {
      await refreshDashboard();
    } catch (refreshError) {
      setFormError(`Job submitted, but the dashboard could not refresh: ${refreshError.message}`);
    }
  } catch (error) {
    setFormError(error.message);
    button.disabled = Boolean(state.activeJobId);
  } finally {
    button.innerHTML = "<span>▶</span> Start simulation";
  }
}

function socPresetConfig(preset) {
  const all = ["port_scan", "dos_burst", "connection_spike", "failed_auth", "abnormal_packet_size", "udp_anomaly", "iot_botnet_c2"];
  const configs = {
    all: { attacks: all, ratio: 30, rows: 30000 },
    stealth: { attacks: ["iot_botnet_c2", "failed_auth"], ratio: 20, rows: 15000 },
    recon: { attacks: ["port_scan", "dos_burst", "connection_spike"], ratio: 40, rows: 20000 },
    covert: { attacks: ["abnormal_packet_size", "udp_anomaly"], ratio: 25, rows: 15000 },
    benign: { attacks: [], ratio: 0, rows: 15000 },
    custom: null,
  };
  return configs[preset] || configs.all;
}

function setSocAttackSelection(attacks) {
  document.querySelectorAll("#socAttackPills input[type=checkbox]").forEach((checkbox) => {
    checkbox.checked = attacks.includes(checkbox.value);
  });
}

async function generateAndRunSocScenario() {
  const preset = byId("socPreset").value;
  const presetConfig = socPresetConfig(preset);
  let selectedAttacks = [];
  let ratio = Number(byId("socAttackRatio").value) / 100;
  let rows = Number(byId("socRows").value);

  if (presetConfig) {
    selectedAttacks = presetConfig.attacks;
    ratio = presetConfig.ratio / 100;
    rows = presetConfig.rows;
  } else {
    selectedAttacks = Array.from(document.querySelectorAll("#socAttackPills input:checked")).map((input) => input.value);
  }

  const payload = {
    scenario_name: byId("socScenarioName").value.trim() || undefined,
    total_rows: rows,
    attack_ratio: ratio,
    selected_attacks: selectedAttacks,
    normal_profiles: ["idle_iot", "https_browsing", "video_webrtc", "cloud_backup", "gaming_voip", "router_chatter"],
  };

  byId("socGenerateRun").disabled = true;
  byId("socScopeBadge").hidden = true;
  byId("socStatus").textContent = "Generating scope-verified scenario...";

  try {
    const response = await api("/api/soc/generate-scenario", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    byId("socDatasetPath").value = response.file_path;
    byId("socScopeBadge").hidden = false;
    byId("socStatus").textContent = `${response.summary.normal_rows} Normal / ${response.summary.attack_rows} Attack · ${response.summary.violations} violations`;

    await refreshDashboard();
    await refreshSocShowcase();
  } catch (error) {
    byId("socStatus").textContent = `Generation failed: ${error.message}`;
  } finally {
    byId("socGenerateRun").disabled = false;
  }
}

async function refreshSocShowcase() {
  try {
    const data = await api("/api/soc/showcase");
    const existing = byId("socChartBars");
    if (existing) {
      existing.innerHTML = data.bars.map((bar) => `<div class="soc-bar-row"><span>${bar.label}</span><strong>${bar.count}</strong></div>`).join("");
    }
  } catch (error) {
    console.warn("SOC showcase refresh failed", error);
  }
}

async function boot() {
  try {
    await loadOptions();
    await refreshDashboard();
  } catch (error) {
    setFormError(`Could not connect to the local simulation service: ${error.message}`);
  }
  byId("simulationForm").addEventListener("submit", submitSimulation);
  byId("socPreset").addEventListener("change", () => {
    const config = socPresetConfig(byId("socPreset").value);
    if (config) {
      setSocAttackSelection(config.attacks);
      byId("socRows").value = String(config.rows);
      byId("socRowsValue").textContent = String(config.rows);
      byId("socAttackRatio").value = String(config.ratio);
      byId("socAttackValue").textContent = `${config.ratio}%`;
    }
  });
  byId("socRows").addEventListener("input", () => { byId("socRowsValue").textContent = byId("socRows").value; });
  byId("socAttackRatio").addEventListener("input", () => { byId("socAttackValue").textContent = `${byId("socAttackRatio").value}%`; });
  byId("socSelectAll").addEventListener("click", () => setSocAttackSelection(["port_scan", "dos_burst", "connection_spike", "failed_auth", "abnormal_packet_size", "udp_anomaly", "iot_botnet_c2"]));
  byId("socClearAll").addEventListener("click", () => setSocAttackSelection([]));
  byId("socGenerateRun").addEventListener("click", generateAndRunSocScenario);
  byId("refreshButton").addEventListener("click", () => {
    refreshDashboard().catch((error) => setFormError(error.message));
  });
}

document.addEventListener("DOMContentLoaded", boot);
