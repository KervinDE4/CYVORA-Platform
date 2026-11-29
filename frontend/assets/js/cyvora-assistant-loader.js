(function () {
  "use strict";
  if (window.__cyvoraAssistantLoaderStarted) return;
  window.__cyvoraAssistantLoaderStarted = true;
  const script = document.currentScript;
  const base = new URL("../", script.src);
  const css = document.createElement("link");
  css.rel = "stylesheet";
  css.href = new URL("css/chatbot.css", base).href;
  document.head.appendChild(css);
  function load(src) {
    return new Promise((resolve, reject) => {
      const node = document.createElement("script");
      node.src = new URL(src, base).href;
      node.onload = resolve;
      node.onerror = reject;
      document.head.appendChild(node);
    });
  }
  load("js/chatbot-faq.js")
    .then(() => load("js/chatbot.js"))
    .catch(error => console.error("CYVORA assistant could not load:", error));
})();