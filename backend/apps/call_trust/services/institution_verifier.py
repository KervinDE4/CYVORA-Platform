"""Grounded organisation lookup for Call Trust."""
import ipaddress
import json
import os
import re
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

USER_AGENT = "CYVORA-InstitutionVerifier/1.0"
PHONE_PATTERN = re.compile(r"(?:\+?\d[\d\s().-]{6,}\d)")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts = []
        self.links = []
        self._anchor_href = None
        self._anchor_text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "a":
            self._anchor_href = attrs.get("href")
            self._anchor_text = []
            if (attrs.get("href") or "").lower().startswith("tel:"):
                self.links.append((attrs["href"], "Telephone"))

    def handle_data(self, data):
        clean = data.strip()
        if clean:
            self.text_parts.append(clean)
            if self._anchor_href is not None:
                self._anchor_text.append(clean)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._anchor_href is not None:
            self.links.append((self._anchor_href, " ".join(self._anchor_text).strip()))
            self._anchor_href = None
            self._anchor_text = []


def _https_url(value):
    value = str(value or "").strip()
    if not value:
        return None
    if not value.startswith(("https://", "http://")):
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    return value


def _host(url):
    return (urlparse(url).hostname or "").lower().removeprefix("www.")


def _is_public_host(host):
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return False
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            }
        except (OSError, ValueError):
            return False
    return bool(addresses) and all(
        address.is_global and not address.is_private and not address.is_loopback
        and not address.is_link_local and not address.is_multicast and not address.is_reserved
        for address in addresses
    )


def _same_site(url, root_host):
    host = _host(url)
    return bool(
        host and _is_public_host(host)
        and (host == root_host or host.endswith("." + root_host))
    )


def _gemini_grounded_search(name, country):
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None, "unavailable"

    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent?key={api_key}"
    )
    prompt = (
        "Identify the organisation below using Google Search. Prefer its own official "
        "website, not directories, social media, or Wikipedia. Return ONLY a JSON object "
        "with keys organisation_name, official_website, country, short_description. "
        "If you cannot confidently identify an official website, set official_website "
        "to an empty string. Never invent a URL. The URL must be supported by search results.\n"
        f"Organisation: {name}\nCountry/region: {country}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "tools": [{"google_search": {}}],
        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 500},
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=15)
        response.raise_for_status()
        candidate = (response.json().get("candidates") or [])[0]
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "\n".join(part.get("text", "") for part in parts if part.get("text"))
        metadata = candidate.get("groundingMetadata") or {}
        chunks = metadata.get("groundingChunks") or []
        grounded_sources = []
        for chunk in chunks:
            web = chunk.get("web") or {}
            uri = _https_url(web.get("uri"))
            if uri and uri not in grounded_sources:
                grounded_sources.append(uri)
        if not text or not grounded_sources:
            return None, "not_confirmed"

        cleaned = text.strip()
        fence = chr(96) * 3
        if cleaned.startswith(fence):
            cleaned = re.sub(r"^" + re.escape(fence) + r"(?:json)?\s*|\s*" + re.escape(fence) + r"$", "", cleaned, flags=re.I)
        match = re.search(r"\{.*\}", cleaned, flags=re.S)
        if not match:
            return None, "not_confirmed"
        data = json.loads(match.group(0))
        candidate_site = _https_url(data.get("official_website"))
        if not candidate_site:
            return None, "not_confirmed"

        candidate_host = _host(candidate_site)
        grounded_hosts = {_host(source) for source in grounded_sources}
        host_is_grounded = any(
            candidate_host == item
            or candidate_host.endswith("." + item)
            for item in grounded_hosts
        )
        if not host_is_grounded:
            return None, "not_confirmed"

        return {
            "organisation_name": str(data.get("organisation_name") or name)[:160],
            "official_website": candidate_site,
            "country": str(data.get("country") or country)[:80],
            "short_description": str(data.get("short_description") or "")[:300],
            "grounded_sources": grounded_sources[:8],
        }, "found"
    except Exception:
        return None, "unavailable"


def _fetch_official_contacts(website):
    root_host = _host(website)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html"}
    queue = [website]
    visited = set()
    contacts = []
    source_urls = []

    while queue and len(visited) < 3:
        page_url = queue.pop(0)
        if page_url in visited or not _same_site(page_url, root_host):
            continue
        visited.add(page_url)
        try:
            # Validate every redirect before following it; never allow a public
            # page to redirect the server to localhost or a private network.
            current_url = page_url
            response = None
            for _ in range(4):
                if not _same_site(current_url, root_host):
                    response = None
                    break
                response = requests.get(
                    current_url,
                    headers=headers,
                    timeout=6,
                    allow_redirects=False,
                )
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")
                    if not location:
                        response = None
                        break
                    current_url = urljoin(current_url, location)
                    continue
                response.raise_for_status()
                break
            if response is None or response.is_redirect or response.is_permanent_redirect:
                continue
            final_url = current_url
            if not _same_site(final_url, root_host):
                continue
            html = response.text[:1_000_000]
        except Exception:
            continue

        source_urls.append(final_url)
        parser = _PageParser()
        try:
            parser.feed(html)
        except Exception:
            pass

        for href, label in parser.links:
            href = (href or "").strip()
            if href.lower().startswith("tel:"):
                number = re.sub(r"^tel:", "", href, flags=re.I).strip()
                digits = re.sub(r"\D", "", number)
                if 7 <= len(digits) <= 15:
                    contacts.append({
                        "number": number,
                        "label": label or "Published telephone",
                        "source_url": final_url,
                    })
                continue

            target = urljoin(final_url, href)
            if (
                _same_site(target, root_host)
                and re.search(r"contact|about|support|help|directory|telephone", (href + " " + label).lower())
                and target not in visited
                and target not in queue
            ):
                queue.append(target)

        page_text = "\n".join(parser.text_parts)
        if re.search(r"contact|telephone|phone|call us|helpline|switchboard", page_text, re.I):
            for line in page_text.splitlines():
                if not re.search(r"contact|telephone|phone|call|helpline|switchboard|admissions", line, re.I):
                    continue
                for match in PHONE_PATTERN.findall(line):
                    number = re.sub(r"\s+", " ", match).strip(" .,-")
                    digits = re.sub(r"\D", "", number)
                    if 7 <= len(digits) <= 15:
                        contacts.append({
                            "number": number,
                            "label": "Published contact number",
                            "source_url": final_url,
                        })

    unique = []
    seen = set()
    for item in contacts:
        key = re.sub(r"\D", "", item["number"])
        if key and key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:8], list(dict.fromkeys(source_urls))


def lookup_institution(name, country="Eswatini"):
    """Return grounded organisation details without asserting caller identity."""
    name = re.sub(r"\s+", " ", str(name or "")).strip()[:160]
    country = re.sub(r"\s+", " ", str(country or "Eswatini")).strip()[:80]
    if len(name) < 2:
        return {
            "status": "not_confirmed",
            "message": "Enter an organisation name containing at least two characters.",
            "organisation_name": name,
            "official_website": None,
            "contacts": [],
            "sources": [],
        }

    result, search_status = _gemini_grounded_search(name, country)
    if not result:
        if search_status == "unavailable":
            message = (
                "Live organisation search is unavailable. The server needs a configured "
                "GEMINI_API_KEY with Google Search grounding enabled."
            )
        else:
            message = (
                "CYVORA could not establish a reliable official website from its search "
                "sources. This does not prove that the organisation does not exist."
            )
        return {
            "status": search_status,
            "message": message,
            "organisation_name": name,
            "official_website": None,
            "contacts": [],
            "sources": [],
        }

    contacts, contact_pages = _fetch_official_contacts(result["official_website"])
    sources = list(dict.fromkeys(result["grounded_sources"] + contact_pages))
    return {
        "status": "found",
        "message": (
            "An organisation website was supported by grounded search sources. "
            "This confirms an online presence only; it does not authenticate the caller."
        ),
        "organisation_name": result["organisation_name"],
        "country": result["country"],
        "description": result["short_description"],
        "official_website": result["official_website"],
        "contacts": contacts,
        "sources": sources[:10],
        "contact_message": (
            "Use these published details to contact the organisation independently."
            if contacts
            else "No public telephone number could be reliably extracted. Open the official website and use its contact page."
        ),
    }
