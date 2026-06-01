SET(LIB_SOURCES
    aes128.c
    blocklist.c
    cachehash.c
    constraint.c
    csv.c
    lockfd.c
    logger.c
    pbm.c
    queue.c
    random.c
    rijndael-alg-fst.c
    util.c
    xalloc.c
    ipaddr.c
)

add_library(zmaplib STATIC ${LIB_SOURCES})

target_link_libraries(
    zmaplib
    ${JUDY_LIBRARIES}
)

target_include_directories (zmaplib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
