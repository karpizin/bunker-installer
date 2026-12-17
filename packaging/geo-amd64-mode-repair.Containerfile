ARG RC19_GEO_PARENT
FROM ${RC19_GEO_PARENT}
USER 0:0
RUN chmod 0555 /usr/local/bin/bunker-geo /usr/local/bin/geo-pack /usr/local/bin/gnss-emulator \
    && chmod 0444 /usr/share/bunker-geo/gnss-routes/*.json
USER bunker
