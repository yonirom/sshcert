"use strict";

const API_HEADERS = {
  "X-Requested-With": "sshcert-ui",
};

const bannerEl = document.getElementById("status-banner");
const configPathEl = document.getElementById("config-path");
const defaultsForm = document.getElementById("defaults-form");
const defaultPrincipalsEl = document.getElementById("default-principals");
const defaultExtensionsEl = document.getElementById("default-extensions");
const defaultValidForEl = document.getElementById("default-valid-for");
const createUserForm = document.getElementById("create-user-form");
const createUserExtensionsEl = document.getElementById("create-user-extensions");
const userCountEl = document.getElementById("user-count");
const usersListEl = document.getElementById("users-list");

let knownExtensions = [];

function showBanner(message, type) {
  bannerEl.textContent = message;
  bannerEl.className = `banner ${type}`;
}

function parseCsv(value) {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function uniqueExtensions(current) {
  return Array.from(new Set([...knownExtensions, ...(current || [])]));
}

async function apiRequest(path, method = "GET", body = undefined) {
  const headers = { ...API_HEADERS };
  const opts = { method, headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  if (resp.status === 204) {
    return null;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

function renderExtensionCheckboxes(container, options, checkedList) {
  container.textContent = "";
  const checkedSet = new Set(checkedList || []);
  for (const ext of options) {
    const label = document.createElement("label");
    label.className = "inline";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.name = "extensions";
    input.value = ext;
    input.checked = checkedSet.has(ext);
    label.append(input, ` ${ext}`);
    container.append(label);
  }
}

function checkedValues(container) {
  return Array.from(container.querySelectorAll('input[name="extensions"]:checked')).map(
    (el) => el.value
  );
}

function makeField(labelText, mutedText, inputEl) {
  const label = document.createElement("label");
  label.append(labelText);
  if (mutedText) {
    const span = document.createElement("span");
    span.className = "muted";
    span.textContent = ` ${mutedText}`;
    label.append(span);
  }
  label.append(inputEl);
  return label;
}

function makeClearCheckbox(name, text) {
  const label = document.createElement("label");
  label.className = "inline";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.name = name;
  label.append(cb, ` ${text}`);
  return { label, cb };
}

function buildUserCard(username, entry) {
  const raw = entry.raw || {};
  const effective = entry.effective || {};

  const card = document.createElement("div");
  card.className = "card";

  const header = document.createElement("div");
  header.className = "row";
  const title = document.createElement("h3");
  title.textContent = username;
  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "danger";
  delBtn.textContent = "Delete";
  delBtn.addEventListener("click", async () => {
    if (!window.confirm(`Delete user '${username}'?`)) return;
    try {
      await apiRequest(`/api/users/${encodeURIComponent(username)}`, "DELETE");
      showBanner(`User '${username}' deleted.`, "success");
      await loadConfig();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });
  header.append(title, delBtn);
  card.append(header);

  const meta = document.createElement("p");
  meta.className = "muted";
  const effPrincipals = (effective.principals || []).join(", ") || "(none)";
  const effExtensions = (effective.extensions || []).join(", ") || "(none)";
  meta.textContent =
    `Password: ${raw.password ?? "not set"} | ` +
    `Effective principals: ${effPrincipals} | ` +
    `Effective extensions: ${effExtensions} | ` +
    `Effective valid_for: ${effective.valid_for ?? "(none)"}`;
  card.append(meta);

  const form = document.createElement("form");

  const pwInput = document.createElement("input");
  pwInput.type = "password";
  pwInput.autocomplete = "new-password";
  const clearPw = makeClearCheckbox("clear_password", "Clear password");

  const pkInput = document.createElement("textarea");
  pkInput.value = raw.publickey || "";
  const clearPk = makeClearCheckbox("clear_publickey", "Clear public key");

  const prInput = document.createElement("input");
  prInput.type = "text";
  prInput.value = (raw.principals || []).join(", ");
  const clearPr = makeClearCheckbox("clear_principals", "Clear principals (inherit default)");

  const extFieldset = document.createElement("fieldset");
  const extLegend = document.createElement("legend");
  extLegend.textContent = "Extensions";
  extFieldset.append(extLegend);

  const hasExplicitExt = Object.prototype.hasOwnProperty.call(raw, "extensions");
  const modeName = `ext_mode_${username}`;

  const inheritLabel = document.createElement("label");
  inheritLabel.className = "inline";
  const inheritRadio = document.createElement("input");
  inheritRadio.type = "radio";
  inheritRadio.name = modeName;
  inheritRadio.value = "inherit";
  inheritRadio.checked = !hasExplicitExt;
  inheritLabel.append(inheritRadio, " Inherit default");

  const customLabel = document.createElement("label");
  customLabel.className = "inline";
  const customRadio = document.createElement("input");
  customRadio.type = "radio";
  customRadio.name = modeName;
  customRadio.value = "custom";
  customRadio.checked = hasExplicitExt;
  customLabel.append(customRadio, " Explicit list (leave all unchecked for none)");

  const extBoxDiv = document.createElement("div");
  renderExtensionCheckboxes(
    extBoxDiv,
    uniqueExtensions(raw.extensions),
    hasExplicitExt ? raw.extensions : []
  );

  const clearExt = makeClearCheckbox("clear_extensions", "Clear extensions (inherit default)");
  extFieldset.append(inheritLabel, customLabel, extBoxDiv, clearExt.label);

  const vfInput = document.createElement("input");
  vfInput.type = "text";
  vfInput.value = raw.valid_for || "";
  const clearVf = makeClearCheckbox("clear_valid_for", "Clear valid_for (inherit default)");

  const submitWrap = document.createElement("div");
  const saveBtn = document.createElement("button");
  saveBtn.type = "submit";
  saveBtn.textContent = `Update ${username}`;
  submitWrap.append(saveBtn);

  form.append(
    makeField("New password", "(leave blank to keep current)", pwInput),
    clearPw.label,
    makeField("Public key", "", pkInput),
    clearPk.label,
    makeField("Principals", "(comma-separated; blank keeps current)", prInput),
    clearPr.label,
    extFieldset,
    makeField("Valid for", "(blank keeps current)", vfInput),
    clearVf.label,
    submitWrap
  );

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const payload = {};

    if (clearPw.cb.checked) {
      payload.password = null;
    } else if (pwInput.value) {
      payload.password = pwInput.value;
    }

    if (clearPk.cb.checked) {
      payload.publickey = null;
    } else if (pkInput.value.trim() && pkInput.value.trim() !== (raw.publickey || "")) {
      payload.publickey = pkInput.value.trim();
    }

    if (clearPr.cb.checked) {
      payload.principals = null;
    } else if (prInput.value.trim()) {
      payload.principals = parseCsv(prInput.value);
    }

    if (clearExt.cb.checked || inheritRadio.checked) {
      payload.extensions = null;
    } else if (customRadio.checked) {
      payload.extensions = checkedValues(extBoxDiv);
    }

    if (clearVf.cb.checked) {
      payload.valid_for = null;
    } else if (vfInput.value.trim()) {
      payload.valid_for = vfInput.value.trim();
    }

    try {
      await apiRequest(`/api/users/${encodeURIComponent(username)}`, "PATCH", payload);
      showBanner(`User '${username}' updated.`, "success");
      await loadConfig();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  card.append(form);
  return card;
}

function renderConfig(cfg) {
  knownExtensions = cfg.known_extensions || [];
  configPathEl.textContent = cfg.config_path || "";

  const defaults = cfg.default || {};
  defaultPrincipalsEl.value = (defaults.principals || []).join(", ");
  defaultValidForEl.value = defaults.valid_for || "";
  renderExtensionCheckboxes(
    defaultExtensionsEl,
    uniqueExtensions(defaults.extensions),
    defaults.extensions || []
  );

  renderExtensionCheckboxes(createUserExtensionsEl, knownExtensions, []);

  const users = cfg.users || {};
  const usernames = Object.keys(users);
  userCountEl.textContent = String(usernames.length);
  usersListEl.textContent = "";

  if (usernames.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No users configured.";
    usersListEl.append(empty);
    return;
  }

  for (const username of usernames) {
    usersListEl.append(buildUserCard(username, users[username]));
  }
}

async function loadConfig() {
  try {
    const cfg = await apiRequest("/api/config");
    renderConfig(cfg);
  } catch (err) {
    showBanner(err.message, "error");
  }
}

defaultsForm.addEventListener("submit", async (evt) => {
  evt.preventDefault();
  try {
    await apiRequest("/api/defaults", "PUT", {
      principals: parseCsv(defaultPrincipalsEl.value),
      extensions: checkedValues(defaultExtensionsEl),
      valid_for: defaultValidForEl.value.trim(),
    });
    showBanner("Defaults updated.", "success");
    await loadConfig();
  } catch (err) {
    showBanner(err.message, "error");
  }
});

createUserForm.addEventListener("submit", async (evt) => {
  evt.preventDefault();
  const fd = new FormData(createUserForm);
  const username = String(fd.get("username") || "").trim();
  const payload = { username };

  const password = String(fd.get("password") || "");
  if (password) payload.password = password;

  const publickey = String(fd.get("publickey") || "").trim();
  if (publickey) payload.publickey = publickey;

  const principalsRaw = String(fd.get("principals") || "").trim();
  if (principalsRaw) payload.principals = parseCsv(principalsRaw);

  if (fd.get("extensions_mode") === "custom") {
    payload.extensions = checkedValues(createUserExtensionsEl);
  }

  const validFor = String(fd.get("valid_for") || "").trim();
  if (validFor) payload.valid_for = validFor;

  try {
    await apiRequest("/api/users", "POST", payload);
    createUserForm.reset();
    showBanner(`User '${username}' created.`, "success");
    await loadConfig();
  } catch (err) {
    showBanner(err.message, "error");
  }
});

loadConfig();
