FROM python:3.14-slim
WORKDIR /opt/supplyguard
COPY pyproject.toml constraints.txt README.md ./
COPY src ./src
RUN python -m pip install --no-cache-dir -c constraints.txt . && useradd --create-home --uid 10001 analyst
USER analyst
WORKDIR /home/analyst
ENTRYPOINT ["supplyguard"]
