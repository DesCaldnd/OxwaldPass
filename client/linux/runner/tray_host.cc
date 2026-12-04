#include "tray_host.h"

namespace {
struct TrayHost {
  GtkWindow* window;
  GtkStatusIcon* icon;
  GtkWidget* menu;
  FlMethodChannel* channel;
};

void ShowWindow(TrayHost* tray) {
  gtk_window_present(tray->window);
}

void HandleMethod(FlMethodChannel*, FlMethodCall* call, gpointer data) {
  if (g_strcmp0(fl_method_call_get_name(call), "presentWindow") == 0) {
    ShowWindow(static_cast<TrayHost*>(data));
    fl_method_call_respond_success(call, nullptr, nullptr);
  } else {
    fl_method_call_respond_not_implemented(call, nullptr);
  }
}

void OpenDropzone(GtkMenuItem*, TrayHost* tray) {
  ShowWindow(tray);
  fl_method_channel_invoke_method(tray->channel, "openDropzone", nullptr,
                                  nullptr, nullptr, nullptr);
}

void CloseWindow(GtkMenuItem*, TrayHost* tray) {
  gtk_window_close(tray->window);
}

void ShowTrayWindow(GtkStatusIcon*, TrayHost* tray) {
  ShowWindow(tray);
}

void ShowFromMenu(GtkMenuItem*, TrayHost* tray) {
  ShowWindow(tray);
}

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
void ShowTrayMenu(GtkStatusIcon* icon, guint button, guint timestamp,
                  TrayHost* tray) {
  gtk_menu_popup(GTK_MENU(tray->menu), nullptr, nullptr,
                 gtk_status_icon_position_menu, icon, button, timestamp);
}

void FreeTray(gpointer data) {
  auto* tray = static_cast<TrayHost*>(data);
  gtk_status_icon_set_visible(tray->icon, FALSE);
  g_clear_object(&tray->icon);
  g_clear_object(&tray->menu);
  fl_method_channel_set_method_call_handler(tray->channel, nullptr, nullptr,
                                            nullptr);
  g_clear_object(&tray->channel);
  delete tray;
}
G_GNUC_END_IGNORE_DEPRECATIONS

void AddMenuItem(TrayHost* tray, const char* text, GCallback action) {
  GtkWidget* item = gtk_menu_item_new_with_label(text);
  g_signal_connect(item, "activate", action, tray);
  gtk_menu_shell_append(GTK_MENU_SHELL(tray->menu), item);
}
}  // namespace

G_GNUC_BEGIN_IGNORE_DEPRECATIONS
void attach_tray_host(GtkWindow* window, FlBinaryMessenger* messenger) {
  auto* tray = new TrayHost{};
  tray->window = window;
  tray->icon = gtk_status_icon_new_from_icon_name("security-high");
  tray->menu = gtk_menu_new();
  g_object_ref_sink(tray->menu);
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  tray->channel = fl_method_channel_new(messenger, "ru.oxwald.pass/tray",
                                        FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(tray->channel, HandleMethod, tray,
                                            nullptr);
  gtk_status_icon_set_tooltip_text(tray->icon, "OxwaldPass");
  AddMenuItem(tray, "Открыть OxwaldPass", G_CALLBACK(ShowFromMenu));
  AddMenuItem(tray, "Открыть Dropzone", G_CALLBACK(OpenDropzone));
  gtk_menu_shell_append(GTK_MENU_SHELL(tray->menu),
                        gtk_separator_menu_item_new());
  AddMenuItem(tray, "Выйти из приложения", G_CALLBACK(CloseWindow));
  gtk_widget_show_all(tray->menu);

  g_signal_connect(tray->icon, "activate", G_CALLBACK(ShowTrayWindow), tray);
  g_signal_connect(tray->icon, "popup-menu", G_CALLBACK(ShowTrayMenu), tray);
  g_object_set_data_full(G_OBJECT(window), "oxwald-pass-tray", tray, FreeTray);
}
G_GNUC_END_IGNORE_DEPRECATIONS
