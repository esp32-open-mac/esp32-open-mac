#pragma once

#include <stddef.h>
#include <stdint.h>

typedef int BaseType_t;
typedef unsigned int UBaseType_t;
typedef uint32_t TickType_t;

#define pdFALSE ((BaseType_t)0)
#define pdTRUE  ((BaseType_t)1)
#define pdPASS  pdTRUE

#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))

typedef struct {
    int locked;
} portMUX_TYPE;

#define portMUX_INITIALIZER_UNLOCKED { 0 }

#define portENTER_CRITICAL(mux) do { (void)(mux); } while (0)
#define portEXIT_CRITICAL(mux)  do { (void)(mux); } while (0)
#define portYIELD_FROM_ISR(hptw) do { (void)(hptw); } while (0)

static inline BaseType_t xPortInIsrContext(void) {
    return pdFALSE;
}
