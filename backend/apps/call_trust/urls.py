from django.urls import path
from .views import CallTrustHistoryView, CallTrustReportView, CallTrustVerifyView
from .institution_views import InstitutionLookupView

urlpatterns = [
    path("institution-lookup/", InstitutionLookupView.as_view(), name="call-trust-institution-lookup"),
    path("verify/", CallTrustVerifyView.as_view(), name="call-trust-verify"),
    path("history/", CallTrustHistoryView.as_view(), name="call-trust-history"),
    path("report/", CallTrustReportView.as_view(), name="call-trust-report"),
]



