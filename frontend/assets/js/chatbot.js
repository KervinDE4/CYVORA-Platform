(() => {
  const faq = window.CyvoraChatbotFaq || [];
  const languageCopy = {
    en: { welcome: "Hi, I'm the CYVORA assistant. Ask me about digital safety, CallTrust, ThreatScan or customer care.", placeholder: "Type your question…", send: "Send", fallback: "I'm sorry, I don't have enough verified information to answer that confidently. You can contact our customer-care team on +268 7698 5110 for assistance.", languageNotice: "FAQ answers are currently provided in English. siSwati and isiZulu translations are being reviewed." },
    ss: { welcome: "Sawubona, ngingumsiti we-CYVORA. Ngibute ngekutinikela nge-inthanethi, CallTrust, ThreatScan noma lusito lwemakhasimende.", placeholder: "Bhala umbuto wakho…", send: "Tfumela", fallback: "Ngiyacolisa, anginalo lwati lolucinisekisiwe lolwenele kuphendvula ngalokucinisekile. Shayela lusito lwemakhasimende ku +268 7698 5110.", languageNotice: "Timphendvulo letigciniwe tisahunyushwa futsi tibuyeketwa ngulabakhuluma siSwati." },
    zu: { welcome: "Sawubona, ngingumsizi we-CYVORA. Buza ngokuphepha kwedijithali, i-CallTrust, i-ThreatScan noma usizo lwamakhasimende.", placeholder: "Thayipha umbuzo wakho…", send: "Thumela", fallback: "Ngiyaxolisa, anginalo ulwazi oluqinisekisiwe olwanele lokuphendula ngokuqiniseka. Shayela usizo lwamakhasimende ku +268 7698 5110.", languageNotice: "Izimpendulo ze-FAQ zisahunyushwa futhi zibuyekezwa abantu abakhuluma isiZulu." }
  };
  const normalize = (value) => value.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9\s]/g, " ").replace(/\s+/g, " ").trim();
  const escapeHTML = (value) => value.replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

  function scoreEntry(query, entry) {
    const normalizedQuery = normalize(query);
    const queryWords = new Set(normalizedQuery.split(" ").filter((word) => word.length > 2));
    let score = 0;
    for (const term of [entry.question, entry.category, ...entry.terms]) {
      const normalizedTerm = normalize(term);
      if (normalizedTerm && normalizedQuery.includes(normalizedTerm)) score += normalizedTerm.includes(" ") ? 8 : 5;
      for (const word of normalizedTerm.split(" ")) if (word.length > 2 && queryWords.has(word)) score += 1;
    }
    return score;
  }

  function findAnswer(query) {
    const ranked = faq.map((entry) => ({ entry, score: scoreEntry(query, entry) })).sort((a, b) => b.score - a.score);
    return ranked[0]?.score >= 5 ? ranked[0].entry : null;
  }

  function start() {
    if (document.getElementById("cyvora-chatbot")) return;
    const root = document.createElement("section");
    root.id = "cyvora-chatbot";
    root.className = "cyvora-chatbot";
    root.setAttribute("aria-label", "CYVORA assistant");
    root.innerHTML = `
      <button class="cyvora-chat-launcher" type="button" aria-label="Open CYVORA assistant" aria-expanded="false" aria-controls="cyvora-chat-panel">
        <span class="cyvora-chat-launcher-mark" aria-hidden="true">C</span><span>Ask CYVORA</span>
      </button>
      <section id="cyvora-chat-panel" class="cyvora-chat-panel" aria-label="CYVORA assistant chat" aria-hidden="true" inert>
        <header class="cyvora-chat-header">
          <div class="cyvora-chat-brand"><span class="cyvora-chat-brand-mark" aria-hidden="true">C</span><div><strong>CYVORA Assistant</strong><span>Digital safety, made clearer</span></div></div>
          <div class="cyvora-chat-header-actions">
            <label class="sr-only" for="cyvora-chat-language">Assistant language</label>
            <select id="cyvora-chat-language" aria-label="Assistant language"><option value="en">English</option><option value="ss">siSwati</option><option value="zu">isiZulu</option></select>
            <button class="cyvora-chat-close" type="button" aria-label="Close assistant">Close</button>
          </div>
        </header>
        <div class="cyvora-chat-notice" role="note"></div>
        <div class="cyvora-chat-messages" role="log" aria-live="polite" aria-relevant="additions text"></div>
        <form class="cyvora-chat-form">
          <label class="sr-only" for="cyvora-chat-input">Your question</label>
          <input id="cyvora-chat-input" name="question" type="text" maxlength="500" autocomplete="off" required />
          <button type="submit" class="cyvora-chat-send"></button>
        </form>
        <p class="cyvora-chat-disclaimer">Answers use CYVORA&apos;s built-in FAQ. Don&apos;t share passwords, PINs or OTPs.</p>
      </section>`;
    document.body.append(root);

    const launcher = root.querySelector(".cyvora-chat-launcher");
    const panel = root.querySelector(".cyvora-chat-panel");
    const closeButton = root.querySelector(".cyvora-chat-close");
    const languageSelect = root.querySelector("#cyvora-chat-language");
    const input = root.querySelector("#cyvora-chat-input");
    const form = root.querySelector(".cyvora-chat-form");
    const sendButton = root.querySelector(".cyvora-chat-send");
    const messages = root.querySelector(".cyvora-chat-messages");
    const notice = root.querySelector(".cyvora-chat-notice");
    let language = "en";

    function addMessage(text, type, category) {
      const bubble = document.createElement("div");
      bubble.className = `cyvora-chat-message cyvora-chat-message-${type}`;
      const content = document.createElement("p");
      content.innerHTML = escapeHTML(text).replace(/\n/g, "<br>");
      bubble.append(content);
      if (category) {
        const tag = document.createElement("span");
        tag.className = "cyvora-chat-category";
        tag.textContent = category;
        bubble.append(tag);
      }
      messages.append(bubble);
      messages.scrollTop = messages.scrollHeight;
    }

    function openChat() {
      panel.inert = false;
      panel.setAttribute("aria-hidden", "false");
      launcher.setAttribute("aria-expanded", "true");
      launcher.hidden = true;
      input.focus();
      if (!messages.childElementCount) addMessage(languageCopy[language].welcome, "assistant");
    }

    function closeChat() {
      panel.inert = true;
      panel.setAttribute("aria-hidden", "true");
      launcher.setAttribute("aria-expanded", "false");
      launcher.hidden = false;
      launcher.focus();
    }

    launcher.addEventListener("click", openChat);
    closeButton.addEventListener("click", closeChat);
    languageSelect.addEventListener("change", () => {
      language = languageSelect.value;
      input.placeholder = languageCopy[language].placeholder;
      sendButton.textContent = languageCopy[language].send;
      notice.textContent = language === "en" ? "" : languageCopy[language].languageNotice;
    });
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const question = input.value.trim();
      if (!question) return;
      addMessage(question, "user");
      input.value = "";
      const match = findAnswer(question);
      addMessage(match ? match.answer : languageCopy[language].fallback, "assistant", match?.category);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !panel.inert) closeChat();
    });
    input.placeholder = languageCopy.en.placeholder;
    sendButton.textContent = languageCopy.en.send;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();
