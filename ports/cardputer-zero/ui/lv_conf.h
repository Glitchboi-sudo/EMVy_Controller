/* lv_conf.h — configuración LVGL 9.5 para emvy-zero-ui en el Cardputer Zero.
 * Derivado del lv_conf_cm0.h de CardputerZero/template, pero recortado para el
 * bring-up mínimo: salida por FRAMEBUFFER (/dev/fb0, 16bpp), SIN DRM/FreeType/
 * PNG (fuentes Montserrat internas) para minimizar dependencias y tiempo de
 * compilación en los 414 MB del dispositivo. */
#pragma once

/*==================== COLOR ====================*/
#define LV_COLOR_DEPTH                     16      /* /dev/fb0 = RGB565 (16bpp) */
#define LV_COLOR_16_SWAP                   0

/*==================== MEMORY ====================*/
#define LV_USE_STDLIB_MALLOC               LV_STDLIB_BUILTIN
#define LV_MEM_SIZE                        (16U * 1024U * 1024U)
#define LV_USE_FLOAT                       1

/*==================== OS ====================*/
#define LV_USE_OS                          LV_OS_PTHREAD
#define LV_DRAW_THREAD_STACK_SIZE          (64U * 1024U)

/*==================== DATA BINDING ====================*/
#define LV_USE_OBSERVER                    1

/*==================== LOG ====================*/
#define LV_USE_LOG                         1
#define LV_LOG_LEVEL                       LV_LOG_LEVEL_WARN
#define LV_LOG_PRINTF                      1

/*==================== ASSERT ====================*/
#define LV_USE_ASSERT_NULL                 1
#define LV_USE_ASSERT_MALLOC               1

/*==================== DISPLAY: FBDEV (sin DRM) ====================*/
#ifndef APP_USE_DRM
#define APP_USE_DRM                        0
#endif
#define LV_USE_LINUX_DRM                   APP_USE_DRM
#define LV_USE_LINUX_FBDEV                 1
#define LV_LINUX_FBDEV_RENDER_MODE         LV_DISPLAY_RENDER_MODE_PARTIAL
#define LV_LINUX_FBDEV_BUFFER_COUNT        0
#define LV_LINUX_FBDEV_BUFFER_SIZE         60
#define LV_LINUX_FBDEV_MMAP                1
#define LV_DEF_REFR_PERIOD                 16

/*==================== INPUT ====================*/
#define LV_USE_EVDEV                       1

/*==================== FONTS ====================*/
#define LV_USE_FREETYPE                    0
#define LV_USE_TINY_TTF                    0
#define LV_FONT_MONTSERRAT_10              1
#define LV_FONT_MONTSERRAT_12              1
#define LV_FONT_MONTSERRAT_14              1
#define LV_FONT_MONTSERRAT_16              1
#define LV_FONT_MONTSERRAT_18              1
#define LV_USE_FONT_PLACEHOLDER            1

/*==================== IMAGES (sin libs externas) ====================*/
#define LV_USE_LIBPNG                      0
#define LV_USE_LODEPNG                     0
#define LV_USE_BMP                         0
#define LV_USE_LIBJPEG_TURBO               0
#define LV_USE_TJPGD                       0
#define LV_USE_SNAPSHOT                    1

/*==================== THEMES ====================*/
#define LV_USE_THEME_DEFAULT               1
#define LV_THEME_DEFAULT_DARK              1

/*==================== LAYOUT ====================*/
#define LV_USE_FLEX                        1
#define LV_USE_GRID                        1

/*==================== WIDGETS ====================*/
#define LV_USE_LABEL                       1
#define LV_USE_BUTTON                      1
#define LV_USE_LIST                        1
#define LV_USE_TEXTAREA                    1
#define LV_USE_KEYBOARD                    1

/*==================== EFFECTS ====================*/
#define LV_USE_SHADOW                      1
#define LV_USE_GRADIENTS                   1

/*==================== DRAW BUFFER ====================*/
#define LV_DRAW_BUF_ALIGN                  4
#define LV_DRAW_BUF_STRIDE_ALIGN           4
