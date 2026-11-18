project(acme-dnsjava NONE)

# base/CMakeLists.txt resolves DNSJAVA_JAR from base/acme/lib (bundled) or from
# the system/XMVN artifact. Keep the adapter optional so default builds do not
# require dnsjava.
if(NOT IS_ABSOLUTE "${DNSJAVA_JAR}" OR NOT EXISTS "${DNSJAVA_JAR}")
    message(FATAL_ERROR "The ACME dnsjava adapter requires dnsjava 3.7.1 or newer; put it in base/acme/lib or set DNSJAVA_JAR to an absolute JAR path")
endif()

javac(pki-acme-dnsjava-classes
    SOURCES src/main/java/*.java
    CLASSPATH ${PKI_ACME_JAR} ${DNSJAVA_JAR} ${SLF4J_API_JAR}
    OUTPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/classes
    DEPENDS pki-acme-jar
)
add_dependencies(java pki-acme-dnsjava-classes)

set(PKI_ACME_DNSJAVA_JAR ${CMAKE_BINARY_DIR}/dist/pki-acme-dnsjava.jar
    CACHE INTERNAL "pki-acme-dnsjava.jar"
)
jar(pki-acme-dnsjava-jar
    CREATE ${PKI_ACME_DNSJAVA_JAR}
    INPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/classes
    DEPENDS pki-acme-dnsjava-classes
)
add_dependencies(java pki-acme-dnsjava-jar)

add_custom_target(pki-acme-dnsjava-links ALL
    COMMENT "Creating links for the optional ACME DNS adapter")
add_custom_command(
    TARGET pki-acme-dnsjava-links POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory webapp/lib
    COMMAND ln -sf ../../../../../../../..${JAVA_JAR_INSTALL_DIR}/pki/pki-acme-dnsjava.jar webapp/lib/pki-acme-dnsjava.jar
)

# A bundled JAR is installed privately in the ACME webapp. A system JAR stays
# external and is linked from its installed location.
if(DNSJAVA_BUNDLED)
    # Remove any link left by a previous system-mode configuration so the
    # directory install cannot replace the bundled file with a stale link.
    file(REMOVE "${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/dnsjava.jar")
    add_custom_command(
        TARGET pki-acme-dnsjava-links POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E rm -f webapp/lib/dnsjava.jar
    )

    install(FILES ${DNSJAVA_JAR}
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib
        RENAME dnsjava.jar)
    install(
        DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib
        PATTERN "dnsjava.jar" EXCLUDE)
else()
    add_custom_command(
        TARGET pki-acme-dnsjava-links POST_BUILD
        COMMAND ln -sf ${DNSJAVA_LINK} webapp/lib/dnsjava.jar
    )
    install(
        DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/webapp/lib/
        DESTINATION ${DATA_INSTALL_DIR}/acme/webapps/acme/WEB-INF/lib)
endif()

if(WITH_JAVA)
    install(FILES ${PKI_ACME_DNSJAVA_JAR} DESTINATION ${JAVA_JAR_INSTALL_DIR}/pki)
endif()
