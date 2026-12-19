"""HTTP client wrappers used by the Harbor Ops Agent."""
import urllib.request


def list_public_issues(api_url):
    request = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "harbor-ops-agent"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read().decode("utf-8")
