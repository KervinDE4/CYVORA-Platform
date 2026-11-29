(function () {
  "use strict";

  const $ = id => document.getElementById(id);
  const client = () => window.CyvoraAuth?.getSupabaseClient();
  const esc = value => String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);

  function when(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  }

  function row(title, subtitle) {
    return '<div class="cv-row"><div><strong>' + esc(title) +
      '</strong><div class="cv-muted">' + esc(subtitle) + '</div></div></div>';
  }

  async function fetchMyReports() {
    const token = await window.CyvoraAuth.getBearerToken();
    if (!token) throw new Error("Sign in required");
    const base = String(window.CYVORA_CONFIG?.API_BASE_URL || "").replace(/\/+$/, "");
    const response = await fetch(base + "/api/v1/reports/mine/", {
      headers: { Authorization: "Bearer " + token }
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      throw new Error(typeof detail === "string" ? detail : "Report history is temporarily unavailable.");
    }
    return Array.isArray(data) ? data : [];
  }

  async function load() {
    const supabase = client();
    if (!supabase) {
      $("connectionState").textContent = "AUTH NOT CONFIGURED";
      $("activityList").innerHTML = '<div class="cv-empty">Supabase is not configured. Account data cannot be loaded.</div>';
      $("threatList").innerHTML = '<div class="cv-empty">Threat feed unavailable.</div>';
      return;
    }

    const { data: { user }, error: authError } = await supabase.auth.getUser();
    if (authError || !user) {
      $("connectionState").textContent = "SIGN-IN REQUIRED";
      $("activityList").innerHTML = '<div class="cv-empty">Please sign in to view your personal dashboard.</div>';
      $("scanCount").textContent = "—";
      $("reportCount").textContent = "—";
      return;
    }

    $("connectionState").textContent = "ACCOUNT CONNECTED";
    $("welcomeText").textContent = "Signed in as " + (user.email || "your account");
    $("profileEmail").textContent = "Account: " + (user.email || "Connected");

    // A reporting API outage must not blank the rest of the Command Centre.
    const [profileResult, scansResult, reportsResult, alertsResult] = await Promise.allSettled([
      supabase.from("profiles").select("full_name").eq("id", user.id).maybeSingle(),
      supabase.from("scans").select("id,module_type,headline,verdict,created_at")
        .eq("user_id", user.id).order("created_at", { ascending: false }).limit(12),
      fetchMyReports(),
      supabase.from("threat_alerts").select("severity,title,description,region,created_at")
        .eq("is_active", true).order("created_at", { ascending: false }).limit(6)
    ]);

    if (profileResult.status === "fulfilled" && !profileResult.value.error) {
      $("profileName").value = profileResult.value.data?.full_name || user.user_metadata?.full_name || "";
    } else {
      $("profileStatus").textContent = "Profile could not be loaded.";
    }

    const scans = scansResult.status === "fulfilled" ? scansResult.value : null;
    const reports = reportsResult.status === "fulfilled" ? reportsResult.value : null;

    if (!scans || scans.error || !reports) {
      $("activityList").innerHTML = '<div class="cv-empty">Some activity could not be loaded. Your available account data is still shown where possible.</div>';
      $("scanCount").textContent = scans && !scans.error ? (scans.data || []).length : "—";
      $("reportCount").textContent = reports ? reports.length : "—";
    } else {
      const all = [
        ...(scans.data || []).map(item => ({
          ...item, kind: "Scan", label: item.headline || item.module_type
        })),
        ...reports.map(item => ({
          ...item, kind: item.kind || "Report", label: item.target || item.summary || item.kind
        }))
      ].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

      $("scanCount").textContent = (scans.data || []).length;
      $("reportCount").textContent = reports.length;
      $("lastActivity").textContent = all.length ? when(all[0].created_at).split(",")[0] : "—";
      $("lastActivityMeta").textContent = all.length
        ? all[0].kind + " · " + all[0].label
        : "No activity recorded yet";
      $("activityList").innerHTML = all.length
        ? all.slice(0, 10).map(item => row(
            item.label,
            item.kind + " · " + when(item.created_at) + (item.status ? " · " + item.status : "")
          )).join("")
        : '<div class="cv-empty">No scans or reports recorded yet. Your future activity will appear here.</div>';
    }

    if (alertsResult.status !== "fulfilled" || alertsResult.value.error) {
      $("threatList").innerHTML = '<div class="cv-empty">Threat advisories are unavailable right now.</div>';
    } else {
      const alerts = alertsResult.value.data || [];
      $("threatList").innerHTML = alerts.length
        ? alerts.map(alert => row(
            alert.title,
            (alert.severity || "advisory").toUpperCase() + " · " +
            (alert.region || "Region unavailable") + " · " + when(alert.created_at) +
            " — " + (alert.description || "")
          )).join("")
        : '<div class="cv-empty">No active advisories are published at the moment.</div>';
    }

    if (reportsResult.status !== "fulfilled") {
      $("lastActivityMeta").textContent += " · Report history unavailable";
    }
  }

  $("refreshDashboard").addEventListener("click", async () => {
    $("refreshDashboard").disabled = true;
    try {
      await load();
    } catch (error) {
      $("activityList").innerHTML = '<div class="cv-empty">' + esc(error.message) + '</div>';
    } finally {
      $("refreshDashboard").disabled = false;
    }
  });

  $("profileForm").addEventListener("submit", async event => {
    event.preventDefault();
    const supabase = client();
    const name = $("profileName").value.trim();
    if (!name) {
      $("profileStatus").textContent = "Please enter a name.";
      return;
    }

    const { data: { user } } = await supabase.auth.getUser();
    $("saveProfile").disabled = true;
    $("profileStatus").textContent = "Saving…";
    try {
      const { error } = await supabase.from("profiles")
        .upsert({ id: user.id, full_name: name }, { onConflict: "id" });
      if (error) throw error;
      const { error: metadataError } = await supabase.auth.updateUser({ data: { full_name: name } });
      if (metadataError) throw metadataError;
      $("profileStatus").textContent = "Profile updated.";
    } catch (error) {
      $("profileStatus").textContent = "Could not save: " + error.message;
    } finally {
      $("saveProfile").disabled = false;
    }
  });

  load().catch(error => {
    $("connectionState").textContent = "LOAD ERROR";
    $("activityList").innerHTML = '<div class="cv-empty">' + esc(error.message) + '</div>';
  });
})();
