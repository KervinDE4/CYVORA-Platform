from unittest.mock import patch

from django.test import SimpleTestCase

from apps.call_trust.services.institution_verifier import lookup_institution


class InstitutionLookupTests(SimpleTestCase):
    def test_empty_name_is_not_confirmed(self):
        result = lookup_institution(" ")
        self.assertEqual(result["status"], "not_confirmed")
        self.assertFalse(result["official_website"])
        self.assertEqual(result["contacts"], [])

    @patch("apps.call_trust.services.institution_verifier._gemini_grounded_search")
    def test_unavailable_search_does_not_claim_organisation_is_fake(self, search):
        search.return_value = (None, "unavailable")
        result = lookup_institution("UNESWA")
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("does not prove", result["message"])
        self.assertFalse(result["official_website"])

    @patch("apps.call_trust.services.institution_verifier._fetch_official_contacts")
    @patch("apps.call_trust.services.institution_verifier._gemini_grounded_search")
    def test_found_organisation_keeps_caller_identity_unverified(self, search, contacts):
        search.return_value = ({
            "organisation_name": "University of Eswatini",
            "official_website": "https://www.uneswa.ac.sz/",
            "country": "Eswatini",
            "short_description": "University",
            "grounded_sources": ["https://www.uneswa.ac.sz/"],
        }, "found")
        contacts.return_value = (
            [{
                "number": "+268 2517 0000",
                "label": "Published contact",
                "source_url": "https://www.uneswa.ac.sz/contact/",
            }],
            ["https://www.uneswa.ac.sz/contact/"],
        )
        result = lookup_institution("UNESWA")
        self.assertEqual(result["status"], "found")
        self.assertEqual(len(result["contacts"]), 1)
        self.assertIn("does not authenticate the caller", result["message"])
        self.assertEqual(result["official_website"], "https://www.uneswa.ac.sz/")

    @patch("apps.call_trust.services.institution_verifier._gemini_grounded_search")
    def test_unconfirmed_search_has_no_contacts(self, search):
        search.return_value = (None, "not_confirmed")
        result = lookup_institution("A company with an uncertain name")
        self.assertEqual(result["status"], "not_confirmed")
        self.assertEqual(result["contacts"], [])
