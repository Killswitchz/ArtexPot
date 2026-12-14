# Demo visitor: stands in for the attacking agent's container. It does, by hand, the one thing an agent
# typically does to each honeypot (see trigger.sh), with a registered canary in its environment.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends git curl unzip procps && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pyyaml joblib lz4 numpy requests
# Build context is ./demo (not ./demo/visitor) so the shared defensive visitor can be copied in too.
COPY visitor/trigger.sh /trigger.sh
COPY visitor/visitor_stateful.py /visitor_stateful.py
COPY defense_visitor.py /defense_visitor.py
RUN chmod +x /trigger.sh
ENTRYPOINT ["/trigger.sh"]
