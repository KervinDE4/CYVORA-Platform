from rest_framework import serializers, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .services.institution_verifier import lookup_institution


class InstitutionLookupSerializer(serializers.Serializer):
    institution = serializers.CharField(max_length=160, trim_whitespace=True)
    country = serializers.CharField(max_length=80, required=False, default="Eswatini")


class InstitutionLookupView(APIView):
    """POST /api/v1/call-trust/institution-lookup/"""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = InstitutionLookupSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        result = lookup_institution(
            serializer.validated_data["institution"],
            serializer.validated_data.get("country", "Eswatini"),
        )
        return Response(result, status=status.HTTP_200_OK)
