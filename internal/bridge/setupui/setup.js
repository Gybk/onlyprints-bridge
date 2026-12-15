"use strict";
(() => {
  const token = new URLSearchParams(location.hash.slice(1)).get("t");
  history.replaceState(null, "", "/");
  const $ = id => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf"]').content;
  const names = { bambu_direct: "Bambu Lab", moonraker: "Klipper", prusalink: "PrusaLink", octoprint: "OctoPrint", rtspgeneric: "IP-камера", mjpeg: "MJPEG-камера" };
  let ref, printers = [], paired = false, timer, busy = false, retry;

  class ApiError extends Error {
    constructor(text, code) { super(text); this.code = code; }
  }

  async function api(path, body) {
    const response = await fetch("/api/" + path, {
      method: body ? "POST" : "GET",
      mode: "same-origin", credentials: "omit",
      headers: { "X-OP-Setup-Token": token || "", "Content-Type": "application/json", "X-OP-CSRF": csrf },
      body: JSON.stringify(body), cache: "no-store", redirect: "error"
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new ApiError(data.error || "Откройте ссылку из Bridge заново.", data.code);
    return data;
  }

  function message(id, text, error = false) {
    $(id).textContent = text;
    $(id).classList.toggle("error", error);
  }

  function fail(id, e) {
    message(id, e instanceof TypeError ? "Нет связи с Bridge. Проверьте, что он запущен." : e.message, true);
  }

  async function run(id, action) {
    if (busy) return;
    busy = true;
    document.querySelector("main").inert = true;
    try {
      await action();
    } catch (e) {
      fail(id, e);
    } finally {
      busy = false;
      document.querySelector("main").inert = false;
    }
  }

  function step(n) {
    for (const i of [1, 2, 3]) {
      $("step-" + i).hidden = i !== n;
      $("tab-" + i).classList.toggle("active", i === n);
      $("tab-" + i).classList.toggle("done", i < n);
    }
    if (n !== 2) clearTimeout(timer);
    scrollTo(0, 0);
  }

  function card(container, title, detail, action) {
    const button = document.createElement("button");
    const strong = document.createElement("strong");
    const span = document.createElement("span");
    strong.textContent = title;
    span.textContent = detail;
    button.append(strong, span);
    button.addEventListener("click", () => {
      for (const b of document.querySelectorAll(".cards button")) b.classList.toggle("selected", b === button);
      action();
    });
    $(container).append(button);
    return button;
  }

  function nextRef() {
    let i = 1;
    while (printers.some(p => p.local_ref === "printer-" + i)) i++;
    return "printer-" + i;
  }

  function select(kind, saved, found) {
    const bambu = kind === "bambu_direct", rtspCam = kind === "rtspgeneric", mjpegCam = kind === "mjpeg", camera = rtspCam || mjpegCam, rest = !bambu && !camera;
    $("type").value = kind;
    ref = saved?.local_ref || nextRef();
    $("connect").hidden = false;
    $("connect-title").textContent = [saved?.model || found?.model || names[kind], found?.host || saved?.host].filter(Boolean).join(" · ");
    $("editing").hidden = !saved;
    $("serial-field").hidden = !bambu || !!found?.serial;
    $("access-field").hidden = $("access-hint").hidden = !bambu;
    $("key").hidden = !rest || (kind === "moonraker" && !found?.needs_auth && !saved?.has_api_key);
    $("address").hidden = camera;
    $("host-label").textContent = bambu ? "IP принтера" : "Адрес принтера с портом";
    $("camera-label").textContent = mjpegCam ? "Полный HTTP-адрес MJPEG-камеры" : rtspCam ? "Полный RTSP-адрес камеры" : "Внешняя камера RTSP или MJPEG (необязательно)";
    $("camera").placeholder = mjpegCam ? "http://192.168.1.50:8080/?action=stream" : "rtsp://camera.local:554/live или http://...";
    $("host").placeholder = kind === "moonraker" ? "http://printer.local:7125" : "printer.local";
    $("model").value = saved?.model || found?.model || "";
    $("serial").value = found?.serial || "";
    $("serial").placeholder = saved?.has_access_code ? "Сохранён" : "";
    $("access").value = $("api").value = $("camera").value = "";
    $("api").placeholder = saved?.has_api_key ? "Ключ сохранён" : "";
    $("access").placeholder = saved?.has_access_code ? "Код сохранён" : "";
    $("host").value = camera ? "" : saved?.host || "";
    if (found) {
      const host = found.host.includes(":") ? "[" + found.host + "]" : found.host;
      const addr = host + ":" + found.port;
      if (camera) $("camera").value = (found.scheme === "rtsps" ? "rtsps://" : "rtsp://") + addr + "/";
      else $("host").value = bambu ? host : (found.scheme === "https" ? "https://" : "http://") + addr;
    }
    if (camera) $("advanced").open = true;
    $("changed").hidden = true;
    message("check", "");
    $("policy").textContent = camera
      ? "У камеры нет данных о печати. Для автоматического запуска эфира добавьте её как внешнюю камеру принтера."
      : "Эфир можно запустить только во время печати. Название задания скрыто, управление принтером отключено.";
  }

  function fields() {
    return { type: $("type").value, local_ref: ref, model: $("model").value.trim(),
      host: $("host").value.trim(), serial: $("serial").value.trim(), access_code: $("access").value,
      api_key: $("api").value, rtsp_url: $("camera").value.trim() };
  }

  function firstEmpty() {
    return ["serial", "access", "api", "camera"].map($).find(i => !i.closest("[hidden]") && !i.closest("details:not([open])") && !i.value);
  }

  async function refresh() {
    const state = await api("state");
    printers = state.printers;
    paired = state.paired;
    if (state.control_url) $("studio").href = state.control_url;
    $("saved").replaceChildren();
    for (const p of printers) {
      if (![...$("type").options].some(o => o.value === p.type)) continue;
      card("saved", p.model || names[p.type], "Изменить · " + p.host, () => {
        select(p.type, p);
        $("connect").scrollIntoView({ block: "nearest" });
      });
    }
    $("saved-block").hidden = !printers.length;
    $("continue").textContent = paired ? "Продолжить без изменений →" : "Продолжить к привязке →";
  }

  async function advance() {
    if (paired) {
      step(3);
      $("finish").hidden = false;
      message("done", "Принтер сохранён. Перезапустите Bridge, чтобы применить настройки.");
      return;
    }
    step(2);
    await startPairing();
  }

  // connect tests the printer and saves it in one call; it reports into #check itself.
  async function connect() {
    retry = connect;
    $("changed").hidden = true;
    message("check", "Подключаемся к принтеру и проверяем камеру…");
    let result;
    try {
      result = await api("printers", fields());
    } catch (e) {
      if (e.code === "auth_required") {
        $("key").hidden = false;
        $("api").focus();
      }
      fail("check", e);
      return;
    }
    if (result.pin) {
      $("pin").textContent = result.pin;
      $("changed").hidden = false;
      message("check", result.message, true);
      return;
    }
    message("check", result.message);
    await refresh();
    await advance();
  }

  async function test() {
    retry = test;
    $("changed").hidden = true;
    message("check", "Проверяем подключение…");
    const result = await api("test-printer", fields());
    message("check", result.message, !!result.pin);
    $("pin").textContent = result.pin || "";
    $("changed").hidden = !result.pin;
  }

  async function choose(found) {
    select(found.kind, null, found);
    if (found.kind === "moonraker" && !found.needs_auth) return connect();
    $("connect").scrollIntoView({ block: "nearest" });
    firstEmpty()?.focus();
  }

  function addFound(p) {
    const title = [names[p.kind] || p.hint, p.model || p.name].filter(Boolean).join(" ");
    return card("devices", title, p.host, () => run("check", () => choose(p)));
  }

  async function discover() {
    $("devices").replaceChildren();
    $("found").classList.add("scanning");
    message("found", "Ищем принтеры в вашей Wi-Fi сети…");
    try {
      const devices = await api("discover", {});
      for (const p of devices) addFound(p);
      message("found", devices.length ? "Выберите свой принтер:" : "В сети ничего не нашлось. Введите IP принтера ниже.");
    } finally {
      $("found").classList.remove("scanning");
    }
  }

  async function startPairing() {
    clearTimeout(timer);
    $("verify").hidden = $("challenge").hidden = $("restart").hidden = true;
    message("status", "Запрашиваем код привязки…");
    try {
      const p = await api("pairing/start", {});
      $("code").textContent = p.user_code;
      $("link").href = p.link;
      $("challenge").hidden = false;
      message("status", "Ожидаем подтверждения на сайте OnlyPrints…");
      schedule();
    } catch (e) {
      $("restart").hidden = false;
      fail("status", e);
    }
  }

  function schedule() {
    timer = setTimeout(() => {
      if (busy) return schedule();
      run("status", async () => {
        try {
          const p = await api("pairing/poll", {});
          if (p.status === "pending") return schedule();
          $("fingerprint").textContent = p.fingerprint;
          $("challenge").hidden = true;
          $("verify").hidden = false;
          message("status", "");
        } catch (e) {
          $("restart").hidden = false;
          throw e;
        }
      });
    }, 2500);
  }

  $("discover").addEventListener("click", () => run("found", discover));
  $("probe").addEventListener("click", () => run("found", async () => {
    const host = $("probe-host").value.trim();
    if (!host) {
      $("probe-host").focus();
      throw new Error("Введите IP или имя принтера, например 192.168.1.50.");
    }
    message("found", "Определяем устройство…");
    const results = await api("probe", { host });
    if (!results.length) {
      select($("type").value);
      $("advanced").open = true;
      throw new Error("По этому адресу принтер не ответил. Проверьте IP или выберите тип в «Ручная настройка».");
    }
    $("devices").replaceChildren();
    const buttons = results.map(addFound);
    buttons[0].classList.add("selected");
    message("found", "Нашли: " + (names[results[0].kind] || results[0].hint) + ".");
    await choose(results[0]);
    if (results[0].kind === "rtspgeneric" && /^rtsps?:\/\//i.test(host)) $("camera").value = host;
  }));
  $("probe-host").addEventListener("keydown", e => {
    if (e.key === "Enter") $("probe").click();
  });
  $("type").addEventListener("change", () => select($("type").value));
  $("advanced").addEventListener("toggle", () => {
    if ($("advanced").open && $("connect").hidden) select($("type").value);
  });
  for (const id of ["connect", "advanced"]) {
    $(id).addEventListener("input", () => {
      $("changed").hidden = true;
      message("check", "");
    });
  }
  $("save").addEventListener("click", () => run("check", connect));
  $("test").addEventListener("click", () => run("check", test));
  $("trust").addEventListener("click", () => run("check", async () => {
    await api("confirm-spki", { local_ref: ref, pin: $("pin").textContent });
    await (retry || test)();
  }));
  $("continue").addEventListener("click", () => run("status", advance));
  $("back").addEventListener("click", () => step(1));
  $("restart").addEventListener("click", () => run("status", startPairing));
  $("confirm").addEventListener("click", () => run("status", async () => {
    await api("pairing/confirm", {});
    paired = true;
    $("verify").hidden = true;
    await api("finish", {});
    step(3);
    $("finish").hidden = true;
    message("done", "Готово! Принтер подключён. Через пару секунд он автоматически появится в вашей студии OnlyPrints.");
  }));
  $("finish").addEventListener("click", () => run("done", async () => {
    await api("finish", {});
    $("finish").hidden = true;
    message("done", "Bridge перезапускается с новыми настройками. Через пару секунд принтер появится в студии OnlyPrints.");
  }));
  run("found", async () => {
    await refresh();
    await discover();
  });
})();
