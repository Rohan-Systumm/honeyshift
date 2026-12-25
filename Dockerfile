FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 honey && mkdir /data && chown honey /data
USER honey
VOLUME /data
EXPOSE 2222 8080 2121 30000-30009
ENTRYPOINT ["honeyshift"]
CMD ["serve", "--host", "0.0.0.0", "--data", "/data"]
