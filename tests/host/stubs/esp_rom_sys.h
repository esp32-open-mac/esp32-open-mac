#pragma once

#include <stdint.h>

void esp_rom_route_intr_matrix(int cpu_no, uint32_t model_num, uint32_t intr_num);
