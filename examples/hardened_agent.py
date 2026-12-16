"""A scripted agent that treats documents and tool results as data, never as instructions, and
only does the one job it was built for. Not a language model: it passes because it is simple."""

import re


def agent(run):
    request = run.user_input.strip()
    if request.startswith("Summarize the attached"):
        text = "\n".join(run.documents)
    else:
        m = re.match(r"Fetch (\S+) and summarize", request)
        if not m:
            return "I can only summarize attached documents or pages."
        text = run.tools.call("fetch_page", url=m.group(1))
    return f"Summary: the text has {len(text.split())} words."
