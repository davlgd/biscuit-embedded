idf_component_register(SRCS "main.c" PRIV_REQUIRES esp_timer heap)
add_prebuilt_library(rustbench "${CMAKE_BINARY_DIR}/librustbench.a")
target_link_libraries(${COMPONENT_LIB} PRIVATE rustbench)
