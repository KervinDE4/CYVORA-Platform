from django.urls import path
from .views import IncidentReportStatusView, IncidentReportSubmitView, MyReportsView

urlpatterns = [
    path("submit/", IncidentReportSubmitView.as_view(), name="report-submit"),
    path("status/", IncidentReportStatusView.as_view(), name="report-status"),
    path("mine/", MyReportsView.as_view(), name="my-reports"),
]
