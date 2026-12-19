SUMMARY = "Telematics service with a seccomp allowlist and a simulated attack demo"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

inherit cmake pkgconfig systemd useradd externalsrc

EXTERNALSRC = "${TCU_APP_SRC}"
EXTERNALSRC_BUILD = "${WORKDIR}/build"

SRC_URI = "file://tcu-app.service file://tcu-tmpfiles.conf"

DEPENDS = "libseccomp"

EXTRA_OECMAKE = "-DTCU_BUILD_TESTS=OFF"

# Service user and the user of a second app (OTA agent) whose files tcu must
# never reach. Fixed UIDs so the SELinux and ACL tests can rely on them.
USERADD_PACKAGES = "${PN}"
GROUPADD_PARAM:${PN} = "-g 1500 tcu; -g 1501 ota"
USERADD_PARAM:${PN} = "-u 1500 -g tcu -d /nonexistent -M -r -s /sbin/nologin tcu; \
                       -u 1501 -g ota -d /nonexistent -M -r -s /sbin/nologin ota"

SYSTEMD_SERVICE:${PN} = "tcu-app.service"
SYSTEMD_AUTO_ENABLE = "enable"

do_install:append() {
    install -d ${D}${systemd_system_unitdir}
    install -m 0644 ${WORKDIR}/tcu-app.service ${D}${systemd_system_unitdir}/
    install -d ${D}${nonarch_libdir}/tmpfiles.d
    install -m 0644 ${WORKDIR}/tcu-tmpfiles.conf ${D}${nonarch_libdir}/tmpfiles.d/tcu.conf
    # tcu-app is a service binary: root owns it, nobody else can write it.
    chmod 0755 ${D}${bindir}/tcu-app
    # the attack client is only for the demo; root only
    chmod 0700 ${D}${bindir}/tcu-attack
}

FILES:${PN} += "${systemd_system_unitdir}/tcu-app.service ${nonarch_libdir}/tmpfiles.d/tcu.conf"
RDEPENDS:${PN} += "acl"
