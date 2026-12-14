#pragma once

#include "freertos/FreeRTOS.h"

typedef void (*TaskFunction_t)(void *);
typedef void *TaskHandle_t;

void vTaskDelay(TickType_t ticks);
BaseType_t xTaskCreatePinnedToCore(TaskFunction_t fn,
                                   const char *name,
                                   uint32_t stack_depth,
                                   void *params,
                                   UBaseType_t prio,
                                   TaskHandle_t *handle,
                                   BaseType_t core_id);
