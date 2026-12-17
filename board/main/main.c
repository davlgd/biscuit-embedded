#include <inttypes.h>
#include <stdio.h>
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

extern int bench_once(unsigned index);
extern size_t workspace_bytes(void);

void app_main(void) {
    printf("WORKSPACE %zu\n", workspace_bytes());
    printf("BOARD %s stack=%d free=%zu\n", CONFIG_IDF_TARGET,
           CONFIG_ESP_MAIN_TASK_STACK_SIZE, heap_caps_get_free_size(MALLOC_CAP_8BIT));
    for (unsigned i = 0; i < 9; i++) {
        const unsigned runs = 11;
        for (unsigned run = 0; run < runs; run++) {
            ESP_ERROR_CHECK(heap_caps_monitor_local_minimum_free_size_start());
            size_t before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
            int64_t start = esp_timer_get_time();
            int rc = bench_once(i);
            int64_t elapsed = esp_timer_get_time() - start;
            size_t after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
            size_t low = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
            ESP_ERROR_CHECK(heap_caps_monitor_local_minimum_free_size_stop());
            unsigned free_stack = uxTaskGetStackHighWaterMark(NULL);
            printf("BENCH %u %u %d %" PRId64 " %zu %zu %zu %u\n",
                   i, run, rc, elapsed, before, low, after, free_stack);
            if (rc != 0) {
                printf("FAILED\n");
                return;
            }
        }
    }
    printf("DONE\n");
}
