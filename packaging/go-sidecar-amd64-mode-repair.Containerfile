ARG RC19_MODULE_PARENT
FROM ${RC19_MODULE_PARENT}
ARG RC19_MODULE
USER 0:0
RUN case "$RC19_MODULE" in \
      archivarius) set -- archivarius-bridge archivarius-store ;; \
      aura-home) set -- aura-bridge ;; \
      dataclerk) set -- dataclerk-bridge dataclerk-store ;; \
      mcp-adapter) set -- mcp-adapter ;; \
      n8n) set -- n8n-bridge ;; \
      *) exit 64 ;; \
    esac \
    && for program do chmod 0555 "/usr/local/bin/$program" || exit; done
USER module
