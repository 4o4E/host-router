FROM scratch
ARG TARGETARCH
COPY linux-${TARGETARCH}/host-router /host-router
USER 65532:65532
EXPOSE 3389/tcp 3389/udp 445/tcp
ENTRYPOINT ["/host-router"]
CMD ["-config", "/etc/host-router/config.yaml"]
