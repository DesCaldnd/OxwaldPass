#ifndef RUNNER_TRAY_HOST_H_
#define RUNNER_TRAY_HOST_H_

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>

void attach_tray_host(GtkWindow* window, FlBinaryMessenger* messenger);

#endif  // RUNNER_TRAY_HOST_H_
