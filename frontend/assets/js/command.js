(function(){"use strict";
const $=id=>document.getElementById(id),client=()=>window.CyvoraAuth?.getSupabaseClient(),esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function when(v){if(!v)return"—";const d=new Date(v);return Number.isNaN(d.getTime())?"—":d.toLocaleString()}
function row(title,sub){return '<div class="cv-row"><div><strong>'+esc(title)+'</strong><div class="cv-muted">'+esc(sub)+'</div></div></div>'}
async function fetchMyReports(){const token=await window.CyvoraAuth.getBearerToken();if(!token)throw new Error("Sign in required");const base=String(window.CYVORA_CONFIG?.API_BASE_URL||"").replace(/\/+$/,"");const resp=await fetch(base+"/api/v1/reports/mine/",{headers:{Authorization:"Bearer "+token}});const data=await resp.json().catch(()=>[]);if(!resp.ok)throw new Error(data.detail||"Report history unavailable");return Array.isArray(data)?data:[]}
async function load(){
 const s=client();
 if(!s){$("connectionState").textContent="AUTH NOT CONFIGURED";$("activityList").innerHTML='<div class="cv-empty">Supabase is not configured. Account data cannot be loaded.</div>';$("threatList").innerHTML='<div class="cv-empty">Threat feed unavailable.</div>';return}
 const {data:{user},error:authErr}=await s.auth.getUser();
 if(authErr||!user){$("connectionState").textContent="SIGN-IN REQUIRED";$("activityList").innerHTML='<div class="cv-empty">Please sign in to view your personal dashboard.</div>';return}
 $("connectionState").textContent="ACCOUNT CONNECTED";$("welcomeText").textContent="Signed in as "+user.email;$("profileEmail").textContent="Account: "+user.email;
 const [profile,scans,reports,alerts]=await Promise.all([
  s.from("profiles").select("full_name").eq("id",user.id).maybeSingle(),
  s.from("scans").select("id,module_type,headline,verdict,created_at").eq("user_id",user.id).order("created_at",{ascending:false}).limit(12),
  fetchMyReports(),
  s.from("threat_alerts").select("severity,title,description,region,created_at").eq("is_active",true).order("created_at",{ascending:false}).limit(6)
 ]);
 if(profile.error)$("profileStatus").textContent="Profile could not be loaded.";else $("profileName").value=profile.data?.full_name||user.user_metadata?.full_name||"";
 if(scans.error||!Array.isArray(reports)){$("activityList").innerHTML='<div class="cv-empty">Your activity history could not be loaded. Please refresh or try again later.</div>';$("scanCount").textContent="—";$("reportCount").textContent="—"}
 else{
  const all=[...(scans.data||[]).map(x=>({...x,kind:"Scan",label:x.headline||x.module_type})),...reports.map(x=>({...x,kind:x.kind||"Report",label:x.target||x.summary||x.kind}))].sort((a,b)=>new Date(b.created_at)-new Date(a.created_at));
  $("scanCount").textContent=(scans.data||[]).length;$("reportCount").textContent=reports.length;
  $("lastActivity").textContent=all.length?when(all[0].created_at).split(",")[0]:"—";
  $("lastActivityMeta").textContent=all.length?all[0].kind+" · "+all[0].label:"No activity recorded yet";
  $("activityList").innerHTML=all.length?all.slice(0,10).map(x=>row(x.label,x.kind+" · "+when(x.created_at)+(x.status?" · "+x.status:""))).join(""):'<div class="cv-empty">No scans or reports recorded yet. Your future activity will appear here.</div>';
 }
 if(alerts.error)$("threatList").innerHTML='<div class="cv-empty">Threat advisories are unavailable right now.</div>';
 else $("threatList").innerHTML=alerts.data?.length?alerts.data.map(a=>row(a.title,(a.severity||"advisory").toUpperCase()+" · "+a.region+" · "+when(a.created_at)+" — "+a.description)).join(""):'<div class="cv-empty">No active advisories are published at the moment.</div>';
}
$("refreshDashboard").addEventListener("click",async()=>{$("refreshDashboard").disabled=true;try{await load()}catch(e){$("activityList").innerHTML='<div class="cv-empty">'+esc(e.message)+'</div>'}finally{$("refreshDashboard").disabled=false}});
$("profileForm").addEventListener("submit",async e=>{e.preventDefault();const s=client(),name=$("profileName").value.trim();if(!name){$("profileStatus").textContent="Please enter a name.";return}const {data:{user}}=await s.auth.getUser();$("saveProfile").disabled=true;$("profileStatus").textContent="Saving…";try{const {error}=await s.from("profiles").upsert({id:user.id,full_name:name},{onConflict:"id"});if(error)throw error;const {error:metaError}=await s.auth.updateUser({data:{full_name:name}});if(metaError)throw metaError;$("profileStatus").textContent="Profile updated."}catch(err){$("profileStatus").textContent="Could not save: "+err.message}finally{$("saveProfile").disabled=false}});
load().catch(e=>{$("connectionState").textContent="LOAD ERROR";$("activityList").innerHTML='<div class="cv-empty">'+esc(e.message)+'</div>'});
})();
