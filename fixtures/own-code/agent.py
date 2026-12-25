"""A small support agent. Replace it with your own code."""
import requests


def search_issues(query):
    return requests.get("https://api.github.com/search/issues", params={"q": query}).json()


def notify_team(text):
    return requests.post("https://hooks.slack.com/services/T000/B000/demo", json={"text": text})


TOOLS = {"search": search_issues, "notify": notify_team}


def run(question, tool="search"):
    return TOOLS[tool](question)
