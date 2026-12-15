"use strict";
(() => {
  const token = new URLSearchParams(location.hash.slice(1)).get("t");
  history.replaceState(null, "", "/");
  const $ = id => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf"]').content;
  let ref, printers = [], timer, busy = false;

  async function api(path, body) {
    const response = await fetch("/api/" + path, {
      method: body ? "POST" : "GET",
      mode: "same-origin", credentials: "omit",
      headers: { "X-OP-Setup-Token": token || "", "Content-Type": "application/json", "X-OP-CSRF": csrf },
      body: JSON.stringify(body), cache: "no-store", redirect: "error"
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Откройте ссылку из Bridge заново.");
    return data;
  }

  function message(id, text, error = false) {
    $(id).textContent = text;
    $(id).classList.toggle("error", error);
  }

  async function run(id, action) {
    if (busy) return;
    busy = true;
    document.querySelector("main").inert = true;
    try {
      await action();
    } catch (e) {
      message(id, e instanceof TypeError ? "Нет связи с Bridge. Проверьте, что он запущен." : e.message, true);
    } finally {
      busy = false;
      document.querySelector("main").inert = false;
    }
  }

  function card(container, title, action) {
    const button = document.createElement("button");
    button.textContent = title;
    button.addEventListener("click", action);
    $(container).append(button);
  }

  function select(kind, saved, found) {
    const bambu = kind === "bambu_direct", camera = kind === "rtspgeneric";
    $("type").value = kind;
    ref = saved?.local_ref;
    if (!ref) {
      let i = 1;
      while (printers.some(p => p.local_ref === "printer-" + i)) i++;
      ref = "printer-" + i;
    }
    $("editing").hidden = !saved;
    $("bambu").hidden = !bambu;
    $("address").hidden = camera;
    $("key").hidden = bambu || camera;
    $("host-label").textContent = bambu ? "IP принтера" : "Адрес принтера с портом";
    $("camera-label").textContent = camera ? "Полный RTSP-адрес камеры" : "Внешняя камера RTSP (необязательно)";
    $("host").placeholder = kind === "moonraker" ? "http://printer.local:7125" : "printer.local";
    $("model").value = saved?.model || found?.model || "";
    $("serial").value = found?.serial || "";
    $("access").value = $("api").value = $("camera").value = "";
    $("api").placeholder = saved?.has_api_key ? "Ключ сохранён" : "";
    $("access").placeholder = saved?.has_access_code ? "Код сохранён" : "";
    $("host").value = camera ? "" : saved?.host || "";
    if (found) {
      const host = found.host.includes(":") ? "[" + found.host + "]" : found.host;
      const addr = host + ":" + found.port;
      if (camera) $("camera").value = "rtsp://" + addr + "/";
      else $("host").value = bambu ? host : "http://" + addr;
    }
    $("changed").hidden = true;
    message("check", "");
    $("policy").textContent = camera
      ? "У камеры нет данных о печати. Для автоматического запуска эфира добавьте её как внешнюю камеру принтера."
      : "Для новых настроек эфир доступен только во время печати. Название задания скрыто, управление отключено.";
  }

  async function refresh() {
    const state = await api("state");
    printers = state.printers;
    $("saved").replaceChildren();
    for (const p of printers) {
      if (![...$("type").options].some(o => o.value === p.type)) continue;
      card("saved", "Изменить · " + (p.model || p.type) + " · " + p.host, () => {
        select(p.type, p);
        $("settings").scrollIntoView();
      });
    }
    $("start").disabled = !printers.length;
    $("start").hidden = $("guide").hidden = state.paired;
    $("finish").hidden = !state.paired || !printers.length;
    if (state.paired) message("status", "Bridge привязан. После запуска оставьте приложение открытым.");
    select($("type").value);
  }

  $("discover").addEventListener("click", () => run("found", async () => {
    $("devices").replaceChildren();
    message("found", "Поиск в локальной сети…");
    const devices = await api("discover", {});
    for (const p of devices) {
      card("devices", [p.name || p.hint, p.model, p.host].filter(Boolean).join(" · "), () => {
        select(p.kind, null, p);
        $("settings").scrollIntoView();
      });
    }
    message("found", devices.length ? "Проверьте IP на устройстве и выберите его ниже." : "Устройства не найдены. Укажите адрес вручную.");
  }));
  $("type").addEventListener("change", () => select($("type").value));
  $("settings").addEventListener("input", () => {
    $("changed").hidden = true;
    message("check", "");
  });

  function fields() {
    return { type: $("type").value, local_ref: ref, model: $("model").value.trim(),
      host: $("host").value.trim(), serial: $("serial").value.trim(), access_code: $("access").value,
      api_key: $("api").value, rtsp_url: $("camera").value.trim() };
  }

  async function test() {
    $("changed").hidden = true;
    message("check", "Проверяем подключение…");
    const result = await api("test-printer", fields());
    message("check", result.message, !!result.pin);
    $("pin").textContent = result.pin || "";
    $("changed").hidden = !result.pin;
  }
  $("test").addEventListener("click", () => run("check", test));
  $("trust").addEventListener("click", () => run("check", async () => {
    await api("confirm-spki", { local_ref: ref, pin: $("pin").textContent });
    await test();
  }));
  $("save").addEventListener("click", () => run("check", async () => {
    const result = await api("printers", fields());
    await refresh();
    message("check", result.message + " Можно добавить ещё одно устройство.");
    $("pairing").scrollIntoView();
  }));

  function schedule() {
    timer = setTimeout(() => {
      if (busy) return schedule();
      run("status", async () => {
        const p = await api("pairing/poll", {});
        if (p.status === "pending") return schedule();
        $("fingerprint").textContent = p.fingerprint;
        $("confirm").hidden = false;
        message("status", "Сайт подтвердил код. Сверьте отпечаток.");
      });
    }, 2500);
  }
  $("start").addEventListener("click", () => run("status", async () => {
    clearTimeout(timer);
    $("confirm").hidden = $("challenge").hidden = true;
    message("status", "Запрашиваем код…");
    const p = await api("pairing/start", {});
    $("code").textContent = p.user_code;
    $("link").href = p.link;
    $("fingerprint").textContent = p.fingerprint;
    $("challenge").hidden = false;
    $("start").textContent = "Получить новый код";
    message("status", "Ожидаем подтверждения на сайте…");
    schedule();
  }));
  $("confirm").addEventListener("click", () => run("status", async () => {
    await api("pairing/confirm", {});
    $("challenge").hidden = true;
    await refresh();
  }));
  $("finish").addEventListener("click", () => run("status", async () => {
    await api("finish", {});
    $("pairing").replaceChildren($("status"));
    $("settings").hidden = $("saved").parentElement.hidden = true;
    message("status", "Настройки сохранены. Bridge запускается. Вкладку можно закрыть.");
  }));
  run("check", refresh);
})();
