FROM scratch
ARG TARGETARCH
COPY linux-${TARGETARCH}/rdp-sni-router /rdp-sni-router
USER 65532:65532
EXPOSE 3389/tcp 3389/udp
ENTRYPOINT ["/rdp-sni-router"]
CMD ["-config", "/etc/rdp-sni-router/config.yaml"]
