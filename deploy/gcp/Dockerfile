FROM otel/opentelemetry-collector-contrib:0.120.0

COPY otel-collector-gcp.yaml /etc/otelcol-contrib/config.yaml

EXPOSE 8080

ENTRYPOINT ["/otelcol-contrib"]
CMD ["--config=/etc/otelcol-contrib/config.yaml"]
