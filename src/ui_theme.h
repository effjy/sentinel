#pragma once

#include <gtk/gtk.h>

namespace ui {
void apply_theme();
GtkWidget *style(GtkWidget *widget, const char *css);
GtkWidget *box(GtkOrientation orientation, int gap, const char *css = nullptr);
GtkWidget *label(const char *text, const char *css = nullptr);
GtkWidget *icon(const char *name, int size = 18);
GtkWidget *button(const char *icon, const char *text, const char *css = nullptr);
GtkWidget *panel_title(const char *name, const char *title);
GtkWidget *scroll(GtkWidget *child);
void append(GtkWidget *parent, GtkWidget *child);
void link_to(GtkWidget *button, const char *page);
}
