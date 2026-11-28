(() => {
  // Keep PWA offline support without displaying an installation prompt/button.
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./service-worker.js")
        .catch((error) => console.error("CYVORA service worker registration failed:", error));
    });
  }
})();
