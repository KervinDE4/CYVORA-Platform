import hashlib
from urllib.parse import urlparse
from django.db import IntegrityError, transaction
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from apps.threat_scan.models import ScamReport
from .models import IncidentReport

def _get_jwt_user_id(request):
    user = getattr(request, "user", None)
    if user and getattr(user, "id", None): return str(user.id)
    auth = getattr(request, "auth", None)
    if isinstance(auth, dict) and auth.get("sub"): return str(auth["sub"])
    return None

def _canonicalize_target(module_type, raw_target):
    cleaned = (raw_target or "").strip()
    if module_type == "call_trust":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        return "phone:" + (digits[2:] if digits.startswith("00") else digits)
    lowered = cleaned.lower()
    if "://" in lowered:
        parsed = urlparse(lowered)
        return f"url:{parsed.hostname or ''}{parsed.path.rstrip('/') or '/'}"
    return "payload:" + " ".join(lowered.split())

def _fingerprint_target(module_type, raw_target):
    return hashlib.sha256(_canonicalize_target(module_type, raw_target).encode("utf-8")).hexdigest()

class IncidentReportSubmitView(APIView):
    permission_classes = [IsAuthenticated]
    def post(self, request):
        user_id = _get_jwt_user_id(request)
        if not user_id: return Response({"detail":"Authenticated user ID missing."},status=401)
        module_type = (request.data.get("module_type") or "").strip()
        target_value = (request.data.get("target_value") or "").strip()
        verdict = (request.data.get("verdict") or "SUSPICIOUS").strip().upper()
        risk_level = (request.data.get("risk_level") or "MEDIUM RISK").strip().upper()
        notes = (request.data.get("notes") or "").strip()
        source_record_id = request.data.get("source_record_id") or None
        if module_type not in ("threat_scan","call_trust"): return Response({"detail":"Choose ThreatScan or CallTrust as the report source."},status=400)
        if not target_value: return Response({"detail":"Please provide the suspicious link, number or message."},status=400)
        if len(target_value)>10000 or len(notes)>4000: return Response({"detail":"Report details are too long. Please shorten them."},status=400)
        if verdict in {"SAFE","LEGITIMATE"} and risk_level=="LOW RISK": return Response({"detail":"This result is marked low risk. Submit a report only if you have additional evidence."},status=400)
        fingerprint=_fingerprint_target(module_type,target_value)
        existing=IncidentReport.objects.filter(user_id=user_id,module_type=module_type,target_fingerprint=fingerprint).first()
        if existing: return Response({"detail":"You have already reported this target.","already_reported":True,"report_id":str(existing.id)},status=409)
        try:
            with transaction.atomic():
                report=IncidentReport.objects.create(user_id=user_id,module_type=module_type,source_record_id=source_record_id,target_value=target_value,target_fingerprint=fingerprint,verdict=verdict,risk_level=risk_level,notes=notes)
        except IntegrityError: return Response({"detail":"You have already reported this target."},status=409)
        return Response({"id":str(report.id),"message":"Your report has been recorded for review.","created_at":report.created_at},status=201)

class IncidentReportStatusView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        user_id=_get_jwt_user_id(request)
        if not user_id: return Response({"detail":"Authenticated user ID missing."},status=401)
        module_type=(request.query_params.get("module_type") or "").strip()
        target=(request.query_params.get("target_value") or "").strip()
        if module_type not in ("threat_scan","call_trust") or not target: return Response({"reported":False})
        exists=IncidentReport.objects.filter(user_id=user_id,module_type=module_type,target_fingerprint=_fingerprint_target(module_type,target)).exists()
        return Response({"reported":exists})

class MyReportsView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        user_id=_get_jwt_user_id(request)
        if not user_id: return Response({"detail":"Authenticated user ID missing."},status=401)
        incidents=IncidentReport.objects.filter(user_id=user_id).order_by("-created_at")[:100]
        scams=ScamReport.objects.filter(user_id=user_id).order_by("-created_at")[:100]
        rows=[]
        for r in incidents:
            rows.append({"id":str(r.id),"kind":"Investigation report","module_type":r.module_type,"target":r.target_value[:180],"verdict":r.verdict,"status":"submitted","summary":r.notes or r.risk_level,"created_at":r.created_at})
        for r in scams:
            rows.append({"id":str(r.id),"kind":"Scam report","module_type":"threat_scan","target":r.offender_contact or r.category.replace("_"," "),"verdict":"unverified","status":r.status,"summary":r.description[:240],"created_at":r.created_at})
        rows.sort(key=lambda x:x["created_at"],reverse=True)
        return Response(rows[:100])
