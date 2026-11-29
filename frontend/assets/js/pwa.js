(() => {
  "use strict";

  if (!("serviceWorker" in navigator)) return;

  let refreshing = false;
  let registrationRef = null;

  function showUpdateNotice(registration) {
    if (document.getElementById("cyvora-update-notice")) return;

    const notice = document.createElement("aside");
    notice.id = "cyvora-update-notice";
    notice.setAttribute("role", "status");
    notice.style.cssText = [
      "position:fixed","z-index:99999","left:16px","right:16px","bottom:16px",
      "max-width:560px","margin:0 auto","padding:15px 16px",
      "display:flex","gap:14px","align-items:center","justify-content:space-between",
      "flex-wrap:wrap","background:#0A192F","color:#fff","border:1px solid #315477",
      "border-radius:12px","box-shadow:0 12px 35px rgba(0,0,0,.24)",
      "font:14px/1.45 system-ui,sans-serif"
    ].join(";");

    const message = document.createElement("span");
    message.textContent = "A new version of CYVORA is available. Update now to get the latest modules and fixes.";

    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Update now";
    button.style.cssText = "border:0;border-radius:8px;padding:10px 14px;background:#20B8C7;color:#062033;font-weight:700;cursor:pointer";
    button.addEventListener("click", () => {
      button.disabled = true;
      button.textContent = "Updating…";
      const waitingWorker = registration.waiting;
      if (waitingWorker) waitingWorker.postMessage({ type: "CYVORA_SKIP_WAITING" });
    });

    notice.append(message, button);
    document.body.appendChild(notice);
  }

  async function checkForUpdate(registration) {
    try { await registration.update(); }
    catch (error) { console.info("CYVORA update check deferred:", error); }
  }

  window.addEventListener("load", async () => {
    try {
      registrationRef = await navigator.serviceWorker.register("./service-worker.js", {
        updateViaCache: "none"
      });

      if (registrationRef.waiting && navigator.serviceWorker.controller) {
        showUpdateNotice(registrationRef);
      }

      registrationRef.addEventListener("updatefound", () => {
        const installing = registrationRef.installing;
        if (!installing) return;
        installing.addEventListener("statechange", () => {
          if (
            installing.state === "installed" &&
            navigator.serviceWorker.controller &&
            registrationRef.waiting
          ) showUpdateNotice(registrationRef);
        });
      });

      await checkForUpdate(registrationRef);
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && registrationRef) {
          checkForUpdate(registrationRef);
        }
      });
      window.addEventListener("online", () => {
        if (registrationRef) checkForUpdate(registrationRef);
      });
    } catch (error) {
      console.error("CYVORA service worker registration failed:", error);
    }
  });

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (refreshing) return;
    refreshing = true;
    window.location.reload();
  });
})();
