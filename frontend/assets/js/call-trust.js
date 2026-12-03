// frontend/assets/js/call-trust.js



(function () {
  const OFFICIAL_TRUNKS = {
    "+26825186000": "First National Bank (FNB) Eswatini",
    "+26824056000": "Standard Bank Eswatini",
    "+26876060999": "MTN MoMo Eswatini",
    "+26824064000": "Eswatini Revenue Service (ERS)",
    "+27113560000": "Verified Regional Trunk",
  };

  const DEMAND_LABELS = {
    otp_pin_reset: "OTP / 2FA / PIN Reset",
    account_freeze_alert: "Account Freeze / Security Alert",
    fee_clearance_payment: "Fee / Tax / Clearance Payment",
    remote_access_apk: "Remote Access / APK Install",
    kyc_id_card_details: "KYC / ID / Card Details",
    urgent_loan_prize_refund: "Urgent Loan / Prize / Refund",
  };

  const selectedDemands = new Set();
  let latestCallTrustResult = null;
  let lastInstitutionLookupName = "";

  const form = document.getElementById("callerProbeForm");
  const numberInput = document.getElementById("inboundNumber");
  const institutionSelect = document.getElementById("claimedInstitution");
  const customInstitutionInput = document.getElementById("customInstitution");
  const lookupButton = document.getElementById("lookupInstitutionBtn");
  const lookupStatus = document.getElementById("institutionLookupStatus");
  const lookupResult = document.getElementById("institutionLookupResult");
  const customDemandInput = document.getElementById("customDemand");
  const addCustomDemandButton = document.getElementById("addCustomDemand");
  const chipsContainer = document.getElementById("callerDemandsGroup");
  const demandCountEl = document.getElementById("selectedDemandsCount");
  const btnVerify = document.getElementById("btnVerifyAuth");
  const errorBanner = document.getElementById("probeError");
  const ledgerList = document.getElementById("recentLedgerList");

  const dossierBannerTitle = document.getElementById("dossierBannerTitle");
  const dossierMeta = document.getElementById("dossierMeta");
  const dossierRiskPill = document.getElementById("dossierRiskPill");
  const confidenceValue = document.getElementById("confidenceValue");
  const confidenceLabel = document.getElementById("confidenceLabel");
  const metaTarget = document.getElementById("metaTarget");
  const metaIdentity = document.getElementById("metaIdentity");
  const metaDemands = document.getElementById("metaDemands");
  const metaAttestation = document.getElementById("metaAttestation");
  const forensicsList = document.getElementById("forensicsList");
  const btnToggleForensics = document.getElementById("btnToggleForensics");
  const forensicsBody = document.getElementById("forensicsBody");

  const callReportController = window.CyvoraReportAction?.initReportControl({
  buttonEl: document.getElementById("btnReportCallTrust"),
  statusEl: document.getElementById("callTrustReportStatus"),
  noteInputEl: document.getElementById("callTrustReportNote"),
  moduleType: "call_trust",
  getPayload: () => {
    if (!latestCallTrustResult) return null;
    return {
      targetValue: latestCallTrustResult.phone_number,
      verdict: latestCallTrustResult.verdict,
      riskLevel: latestCallTrustResult.risk_level,
      sourceRecordId: latestCallTrustResult.id || null,
    };
  },
});

  function normalizePhone(raw) {
    return (raw || "").replace(/[^\d+]/g, "");
  }

  function updateDemandCount() {
    demandCountEl.textContent = `${selectedDemands.size} selected`;
  }

  function getClaimedInstitution() {
    if (institutionSelect?.value === "__custom__") {
      return (customInstitutionInput?.value || "").trim();
    }
    return (institutionSelect?.value || "").trim();
  }

  institutionSelect?.addEventListener("change", () => {
    const isCustom = institutionSelect.value === "__custom__";
    customInstitutionInput?.classList.toggle("hidden", !isCustom);
    if (isCustom) customInstitutionInput?.focus();
  });

  addCustomDemandButton?.addEventListener("click", () => {
    const description = (customDemandInput?.value || "").trim();
    if (!description) {
      customDemandInput?.focus();
      return;
    }
    const key = `custom:${description}`;
    if (!selectedDemands.has(key)) {
      selectedDemands.add(key);
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "demand-chip selected";
      chip.dataset.demand = key;
      chip.textContent = description;
      chipsContainer?.appendChild(chip);
      updateDemandCount();
    }
    customDemandInput.value = "";
  });

  async function lookupInstitution() {
    const institution = getClaimedInstitution();
    if (!institution) {
      lookupStatus.textContent = "Enter the institution the caller claimed to represent first.";
      customInstitutionInput?.focus();
      return;
    }
    lookupButton.disabled = true;
    lookupButton.textContent = "Searching...";
    lookupStatus.textContent = "Searching for the organisation and checking its official website...";
    lookupResult.replaceChildren();

    try {
      const apiBase = window.CYVORA_CONFIG?.API_BASE_URL || "http://127.0.0.1:8000";
      const token = await window.CyvoraAuth?.getBearerToken?.();
      if (!token) throw new Error("Please sign in to use institution verification.");
      const response = await fetch(`${apiBase}/api/v1/call-trust/institution-lookup/`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ institution, country: "Eswatini" }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Institution lookup failed (${response.status}).`);

      lastInstitutionLookupName = institution.toLowerCase();
      lookupStatus.textContent = data.message || "Lookup completed.";
      const statusLine = document.createElement("p");
      statusLine.className = "institution-result-status";
      statusLine.textContent = data.status === "found"
        ? `Organisation found: ${data.organisation_name || institution}`
        : data.status === "unavailable"
          ? "Live search is currently unavailable."
          : "The organisation could not be confirmed from available sources.";
      lookupResult.appendChild(statusLine);

      if (data.official_website) {
        const site = document.createElement("a");
        site.href = data.official_website;
        site.target = "_blank";
        site.rel = "noopener noreferrer";
        site.textContent = data.official_website;
        site.className = "institution-source-link";
        lookupResult.appendChild(site);
      }
      if (Array.isArray(data.contacts) && data.contacts.length) {
        const heading = document.createElement("h4");
        heading.textContent = "Public contacts found on the official website";
        lookupResult.appendChild(heading);
        data.contacts.forEach((contact) => {
          const item = document.createElement("div");
          item.className = "institution-contact";
          const number = document.createElement("strong");
          number.textContent = contact.number || "";
          const source = document.createElement("a");
          source.href = contact.source_url;
          source.target = "_blank";
          source.rel = "noopener noreferrer";
          source.textContent = "View source";
          item.append(number, source);
          lookupResult.appendChild(item);
        });
      }
      if (data.contact_message) {
        const guidance = document.createElement("p");
        guidance.className = "institution-guidance";
        guidance.textContent = data.contact_message;
        lookupResult.appendChild(guidance);
      }
      if (Array.isArray(data.sources) && data.sources.length) {
        const sourceHeading = document.createElement("h4");
        sourceHeading.textContent = "Search and contact-page sources";
        lookupResult.appendChild(sourceHeading);
        data.sources.forEach((url) => {
          const link = document.createElement("a");
          link.href = url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = url;
          link.className = "institution-source-link";
          lookupResult.appendChild(link);
        });
      }
      const warning = document.createElement("p");
      warning.className = "institution-warning";
      warning.textContent = "Important: Finding this organisation online does not verify that the caller works for it. Even if the call is rated safe, contact the organisation independently using the official website's published details. Do not call back the number that contacted you or share an OTP, PIN, or password.";
      lookupResult.appendChild(warning);
    } catch (error) {
      lookupStatus.textContent = error?.message || "Institution lookup could not be completed.";
    } finally {
      lookupButton.disabled = false;
      lookupButton.textContent = "Find institution";
    }
  }

  lookupButton?.addEventListener("click", lookupInstitution);

  chipsContainer?.addEventListener("click", (e) => {
    const chip = e.target.closest(".demand-chip");
    if (!chip) return;
    const key = chip.dataset.demand;
    if (selectedDemands.has(key)) {
      selectedDemands.delete(key);
      chip.classList.remove("selected");
    } else {
      selectedDemands.add(key);
      chip.classList.add("selected");
    }
    updateDemandCount();
  });

  btnToggleForensics?.addEventListener("click", () => {
    forensicsBody.classList.toggle("hidden");
  });

  function evaluateLocalFallback(phoneRaw, institution, demands) {
    const normalized = normalizePhone(phoneRaw);
    const isOfficial = Boolean(OFFICIAL_TRUNKS[normalized]);
    let confidence = isOfficial ? 94 : 18;
    confidence -= demands.length * 14;
    if (demands.includes("otp_pin_reset") || demands.includes("remote_access_apk")) {
      confidence -= 10;
    }
    confidence = Math.max(4, Math.min(99, confidence));

    const isSpoofed = !isOfficial || confidence < 45;
    const riskLevel = confidence < 35 ? "HIGH RISK" : confidence < 70 ? "MEDIUM RISK" : "LOW RISK";
    const riskClass = confidence < 35 ? "high" : confidence < 70 ? "medium" : "low";

    const demandNames = demands.map((d) => DEMAND_LABELS[d] || d);
    const notes = [
      isOfficial
        ? `Matched verified outbound trunk for ${OFFICIAL_TRUNKS[normalized]}.`
        : `Inbound number ${phoneRaw} is not on the verified outbound trunk list for "${institution}".`,
      demands.length
        ? `Caller demands flagged (${demandNames.join(", ")}): legitimate institutions do not request OTPs, PINs, or remote apps over unsolicited calls.`
        : "No high-pressure caller demands selected; verify callback via official published number.",
      "Safety directive: hang up and call back using an official bank/utility number from your statement or card.",
    ];

    return {
      phone_number: phoneRaw,
      claimed_institution: institution,
      caller_demands: demands,
      confidence_score: isOfficial ? null : confidence,
      verdict: isSpoofed ? "SPOOFED" : "NUMBER_MATCHED_UNVERIFIED",
      risk_level: riskLevel,
      risk_class: riskClass,
      attestation: isOfficial ? "Configured number-list match only — caller identity unverified" : "No configured number-list match — caller identity unverified",
      notes,
    };
  }

  function renderResult(res) {
    const spoofed = String(res.verdict).toUpperCase() === "SPOOFED";
    const numberMatchedUnverified = String(res.verdict).toUpperCase() === "NUMBER_MATCHED_UNVERIFIED";
    dossierBannerTitle.textContent = spoofed
      ? "CRITICAL WARNING — CALLER NOT VERIFIED"
      : numberMatchedUnverified
        ? "NUMBER MATCH ONLY — CALLER IDENTITY UNVERIFIED"
        : "CALLER IDENTITY REQUIRES INDEPENDENT CONFIRMATION";
    dossierBannerTitle.style.color = spoofed ? "var(--red)" : numberMatchedUnverified ? "var(--amber)" : "var(--amber)";

    dossierMeta.textContent = `DOSSIER REF: #CT-${Math.floor(1000 + Math.random() * 9000)} · JUST ANALYZED`;
    dossierRiskPill.textContent = res.risk_level || (spoofed ? "HIGH RISK" : "LOW RISK");
    dossierRiskPill.className = `risk-pill ${res.risk_class || (spoofed ? "high" : "low")}`;

    confidenceValue.textContent = res.confidence_score == null ? "N/A" : `${res.confidence_score}%`;
    confidenceValue.style.color = spoofed ? "var(--red)" : "var(--amber)";
    confidenceLabel.textContent = spoofed ? "HIGH-RISK SIGNALS" : numberMatchedUnverified ? "NUMBER MATCH ONLY" : "NOT AUTHENTICATED";
    confidenceLabel.style.color = spoofed ? "var(--red)" : "var(--amber)";

    metaTarget.textContent = res.phone_number;
    metaIdentity.textContent = res.claimed_institution;
    const demandsText = (res.caller_demands || []).map((d) => DEMAND_LABELS[d] || d).join(", ");
    metaDemands.textContent = demandsText || "None selected";
    metaAttestation.textContent = res.attestation || "Level C (Gateway Only / Untrusted)";

    // Render API/user-controlled values as text, never as HTML.
    forensicsList.replaceChildren();
    const resultNotes = [...(res.notes || [])];
    resultNotes.push("Safety recommendation (applies even to a LOW RISK or SAFE result): independently contact the claimed institution using the official contact details published on its website. A matching organisation or listed number does not prove this caller is genuine.");
    resultNotes.forEach((note) => {
      const item = document.createElement("li");
      item.textContent = String(note);
      forensicsList.appendChild(item);
    });

    const li = document.createElement("li");
    const phoneLabel = document.createElement("span");
    phoneLabel.textContent = String(res.phone_number || "");
    const verdictLabel = document.createElement("span");
    verdictLabel.className = spoofed ? "tag-spoofed" : "tag-unverified";
    verdictLabel.textContent = spoofed ? "HIGH RISK" : numberMatchedUnverified ? "NUMBER MATCH" : "UNVERIFIED";
    li.append(phoneLabel, verdictLabel);
    ledgerList.prepend(li);

    latestCallTrustResult = res;
    if (typeof callReportController?.refreshForCurrentTarget === "function") {
      callReportController.refreshForCurrentTarget();
    }

  }

  async function initUserBadge() {
    try {
      const supabase = window.CyvoraAuth?.getSupabaseClient?.();
      if (supabase) {
        const { data } = await supabase.auth.getSession();
        const email = data?.session?.user?.email;
        if (email) {
          document.getElementById("userEmailBadge").textContent = email;
        }
      }
    } catch (_) {}
  }
  async function loadRecentHistory() {
  try {
    const apiBase = window.CYVORA_CONFIG?.API_BASE_URL || "http://127.0.0.1:8000";
    const token = await window.CyvoraAuth?.getBearerToken?.();
    if (!token) return;

    const resp = await fetch(`${apiBase}/api/v1/call-trust/history/`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!resp.ok) return;

    const rows = await resp.json();
    if (!Array.isArray(rows) || !rows.length) return;

    ledgerList.replaceChildren();
    rows.slice(0, 6).forEach((row) => {
      const spoofed = String(row.verdict).toUpperCase() === "SPOOFED";
      const item = document.createElement("li");
      const phoneLabel = document.createElement("span");
      phoneLabel.textContent = String(row.phone_number || "");
      const verdictLabel = document.createElement("span");
      verdictLabel.className = spoofed ? "tag-spoofed" : "tag-unverified";
      verdictLabel.textContent = spoofed ? "HIGH RISK" : "UNVERIFIED";
      item.append(phoneLabel, verdictLabel);
      ledgerList.appendChild(item);
    });
  } catch (_) {}
}

  document.getElementById("btnSignOut")?.addEventListener("click", async () => {
    try {
      const supabase = window.CyvoraAuth?.getSupabaseClient?.();
      if (supabase) await supabase.auth.signOut();
    } finally {
      window.location.href = "login.html";
    }
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorBanner.classList.add("hidden");
    errorBanner.textContent = "";

    const phone_number = numberInput.value.trim();
    const claimed_institution = getClaimedInstitution();
    if (!claimed_institution) {
      errorBanner.textContent = "Enter the institution the caller claimed to represent.";
      errorBanner.classList.remove("hidden");
      return;
    }
    const caller_demands = Array.from(selectedDemands).map((d) => d.startsWith("custom:") ? d.slice(7) : d);

    btnVerify.disabled = true;
    btnVerify.textContent = "Verifying...";

    try {
      if (lastInstitutionLookupName !== claimed_institution.toLowerCase()) {
        await lookupInstitution();
      }
      const apiBase = window.CYVORA_CONFIG?.API_BASE_URL || "http://127.0.0.1:8000";
      const token = await window.CyvoraAuth?.getBearerToken?.();
      const headers = { "Content-Type": "application/json" };
      if (token) headers["Authorization"] = `Bearer ${token}`;

      const resp = await fetch(`${apiBase}/api/v1/call-trust/verify/`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          phone_number,
          claimed_institution,
          caller_demands,
        }),
      });

      if (!resp.ok) {
        throw new Error(`Backend endpoint returned ${resp.status}`);
      }

      const data = await resp.json();
      renderResult({
        id: data.id || null,
        phone_number,
        claimed_institution,
        caller_demands,
        confidence_score: Object.prototype.hasOwnProperty.call(data, "confidence_score") ? data.confidence_score : 12,
        verdict: data.verdict ?? "SPOOFED",
        risk_level: data.risk_level ?? "HIGH RISK",
        risk_class: data.risk_class ?? "high",
        attestation: data.attestation ?? "Level C (Gateway Only / Untrusted)",
        notes: data.notes ?? [],
      });
    } catch (err) {
      // Keep the local estimate available, but never present it as a confirmed backend check.
      errorBanner.textContent =
        `Backend verification unavailable (${err?.message || "network error"}). Showing a local estimate only; do not treat it as a confirmed verification.`;
      errorBanner.classList.remove("hidden");
      const fallback = evaluateLocalFallback(phone_number, claimed_institution, caller_demands);
      renderResult(fallback);
    } finally {
      btnVerify.disabled = false;
      btnVerify.textContent = "Verify Authenticity";
    }
  });

  initUserBadge();
  updateDemandCount();
})();