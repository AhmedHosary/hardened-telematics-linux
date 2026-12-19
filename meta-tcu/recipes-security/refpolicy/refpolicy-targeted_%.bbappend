# Add the tcu policy module to the reference policy before it is built.
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI += "file://tcu.te file://tcu.fc file://tcu.if"

do_configure:append() {
    install -d ${S}/policy/modules/services
    install -m 0644 ${WORKDIR}/tcu.te ${WORKDIR}/tcu.fc ${WORKDIR}/tcu.if ${S}/policy/modules/services/
}
