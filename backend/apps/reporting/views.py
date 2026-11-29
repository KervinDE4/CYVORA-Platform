import hashlib
from urllib.parse import urlparse

from django.db import IntegrityError, transaction
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.threat_scan.models import ScamReport
from .models import IncidentReport


ALLOWED_MODULES = {"threat_scan", "call_trust"}
ALLOWED_VERDICTS = {"SUSPICIOUS", "MALICIOUS", "SPOOFED", "SAFE", "LEGITIMATE"}
ALLOWED_RISK_LEVELS = {"LOW RISK", "MEDIUM RISK", "HIGH RISK"}


def _get_jwt_user_id(request):
    user = getattr(request, "user", None)
    if user and getattr(user, "id", None):
        return str(user.id)
    auth = getattr(request, "auth", None)
    if isinstance(auth, dict) and auth.get("sub"):
        return str(auth["sub"])
    return None


def _canonicalize_target(module_type, raw_target):
    cleaned = raw_target.strip()
    if module_type == "call_trust":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        if digits.startswith("00"):
            digits = digits[2:]
        return f"phone:{digits}"

    lowered = cleaned.lower()
    if "://" in lowered:
        parsed = urlparse(lowered)
        host = (parsed.hostname or "").rstrip(".")
        path = parsed.path.rstrip("/") or "/"
        return f"url:{host}{path}"
    return "payload:" + " ".join(lowered.split())


def _fingerprint_target(module_type, raw_target):
    canonical = _canonicalize_target(module_type, raw_target)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class IncidentReportSubmitView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user_id = _get_jwt_user_id(request)
        if not user_id:
            return Response(
                {"detail": "Your authenticated account could not be identified. Please sign in again."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        data = request.data
        module_type = data.get("module_type")
        target_value = data.get("target_value")
        verdict = data.get("verdict", "SUSPICIOUS")
        risk_level = data.get("risk_level", "MEDIUM RISK")
        notes = data.get("notes", "")
        source_record_id = data.get("source_record_id") or None

        if not isinstance(module_type, str) or module_type not in ALLOWED_MODULES:
            return Response(
                {"detail": "Choose ThreatScan or CallTrust as the report source."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not isinstance(target_value, str) or not target_value.strip():
            return Response(
                {"detail": "Please provide the suspicious link, phone number or message."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        target_value = target_value.strip()
        if not isinstance(notes, str):
            return Response({"detail": "Incident notes must be plain text."}, status=400)
        notes = notes.strip()
        if len(target_value) > 10000 or len(notes) > 4000:
            return Response(
                {"detail": "Report details are too long. Please shorten them."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not isinstance(verdict, str) or verdict.strip().upper() not in ALLOWED_VERDICTS:
            return Response({"detail": "Choose a valid assessment."}, status=400)
        if not isinstance(risk_level, str) or risk_level.strip().upper() not in ALLOWED_RISK_LEVELS:
            return Response({"detail": "Choose a valid risk level."}, status=400)

        verdict = verdict.strip().upper()
        risk_level = risk_level.strip().upper()
        if module_type == "call_trust" and not any(ch.isdigit() for ch in target_value):
            return Response({"detail": "Enter a phone number containing digits."}, status=400)
        if verdict in {"SAFE", "LEGITIMATE"} and risk_level == "LOW RISK":
            return Response(
                {"detail": "This result is marked low risk. Submit a report only if you have additional evidence."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if source_record_id:
            try:
                import uuid
                source_record_id = uuid.UUID(str(source_record_id))
            except (ValueError, TypeError, AttributeError):
                return Response({"detail": "The linked scan reference is invalid."}, status=400)

        fingerprint = _fingerprint_target(module_type, target_value)
        existing = IncidentReport.objects.filter(
            user_id=user_id,
            module_type=module_type,
            target_fingerprint=fingerprint,
        ).first()
        if existing:
            return Response(
                {
                    "detail": "You have already reported this target.",
                    "already_reported": True,
                    "report_id": str(existing.id),
                },
                status=status.HTTP_409_CONFLICT,
            )

        try:
            with transaction.atomic():
                report = IncidentReport.objects.create(
                    user_id=user_id,
                    module_type=module_type,
                    source_record_id=source_record_id,
                    target_value=target_value,
                    target_fingerprint=fingerprint,
                    verdict=verdict,
                    risk_level=risk_level,
                    notes=notes,
                )
        except IntegrityError:
            return Response(
                {"detail": "You have already reported this target.", "already_reported": True},
                status=status.HTTP_409_CONFLICT,
            )

        return Response(
            {
                "id": str(report.id),
                "already_reported": False,
                "message": "Your report has been recorded for review.",
                "created_at": report.created_at,
            },
            status=status.HTTP_201_CREATED,
        )


class IncidentReportStatusView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user_id = _get_jwt_user_id(request)
        if not user_id:
            return Response({"detail": "Authenticated user ID missing."}, status=401)

        module_type = (request.query_params.get("module_type") or "").strip()
        target = (request.query_params.get("target_value") or "").strip()
        if module_type not in ALLOWED_MODULES or not target:
            return Response({"reported": False}, status=status.HTTP_200_OK)

        exists = IncidentReport.objects.filter(
            user_id=user_id,
            module_type=module_type,
            target_fingerprint=_fingerprint_target(module_type, target),
        ).exists()
        return Response({"reported": exists}, status=status.HTTP_200_OK)


class MyReportsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user_id = _get_jwt_user_id(request)
        if not user_id:
            return Response({"detail": "Authenticated user ID missing."}, status=401)

        incidents = IncidentReport.objects.filter(user_id=user_id).order_by("-created_at")[:100]
        scams = ScamReport.objects.filter(user_id=user_id).order_by("-created_at")[:100]
        rows = []

        for report in incidents:
            rows.append({
                "id": str(report.id),
                "kind": "Investigation report",
                "module_type": report.module_type,
                "target": report.target_value[:180],
                "verdict": report.verdict,
                "status": "submitted",
                "summary": report.notes or report.risk_level,
                "created_at": report.created_at,
            })

        for report in scams:
            rows.append({
                "id": str(report.id),
                "kind": "Scam report",
                "module_type": "threat_scan",
                "target": report.offender_contact or report.category.replace("_", " "),
                "verdict": "unverified",
                "status": report.status,
                "summary": (report.description or "")[:240],
                "created_at": report.created_at,
            })

        rows.sort(key=lambda row: row["created_at"], reverse=True)
        return Response(rows[:100], status=status.HTTP_200_OK)
