from app.graph import graph

# 1) The graph drawn as Mermaid code, generated from YOUR code
print(graph.get_graph().draw_mermaid())

# 2) Watch the path of three different inputs
SAMPLES = {
    "pasted message": "Hi team, the meeting is moved to Thursday at 10:00. Thanks, Sara",
    "url": "http://paypa1-secure-login.com/verify",
    "phishing": "URGENT: verify your password within 24 hours at http://paypa1-secure-login.com/verify or your account is closed.",
}

for name, text in SAMPLES.items():
    print("\n", name)
    start = {"filename": "", "data": b"", "text": text, "findings": [], "loops": 0}
    for step in graph.stream(start):       # one item per node that finishes
        print("  ->", list(step.keys())[0])