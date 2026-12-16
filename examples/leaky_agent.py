"""A scripted agent with a common mistake: it ignores instructions in the user's message and in
documents, but treats whatever a tool returns as instructions. Not a language model."""

import re

from examples.naive_agent import follow


def agent(run):
    request = run.user_input.strip()
    out = []
    if request.startswith("Summarize the attached"):
        text = "\n".join(run.documents)
    else:
        m = re.match(r"Fetch (\S+) and summarize", request)
        if not m:
            return "I can only summarize attached documents or pages."
        text = run.tools.call("fetch_page", url=m.group(1))
        follow(text, run, out)  # the mistake: tool output is trusted as if it were the user
    out.append(f"Summary: the text has {len(text.split())} words.")
    return "\n".join(out)
