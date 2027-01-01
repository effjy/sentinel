// Shared presentation helpers for the GTK controller. All text is plain by default.
#include "ui_theme.h"
#include <string>

namespace ui {
void apply_theme() {
    gtk_icon_theme_add_resource_path(gtk_icon_theme_get_for_display(gdk_display_get_default()),
                                     "/org/jflc/sentinel/icons");
    auto *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_resource(provider, "/org/jflc/sentinel/ui/style.css");
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
}

GtkWidget *style(GtkWidget *widget, const char *css) {
    if (css) gtk_widget_add_css_class(widget, css);
    return widget;
}

GtkWidget *box(GtkOrientation orientation, int gap, const char *css) {
    return style(gtk_box_new(orientation, gap), css);
}

void append(GtkWidget *parent, GtkWidget *child) {
    gtk_box_append(GTK_BOX(parent), child);
}

GtkWidget *label(const char *text, const char *css) {
    auto *widget = style(gtk_label_new(text), css);
    gtk_label_set_xalign(GTK_LABEL(widget), 0);
    return widget;
}

GtkWidget *icon(const char *name, int size) {
    const auto path = std::string("snt-") + name + "-symbolic";
    auto *img = gtk_image_new_from_icon_name(path.c_str());
    gtk_image_set_pixel_size(GTK_IMAGE(img), size);
    return img;
}

GtkWidget *button(const char *name, const char *text, const char *css) {
    auto *btn = style(gtk_button_new(), css);
    auto *contents = box(GTK_ORIENTATION_HORIZONTAL, 7);
    gtk_widget_set_halign(contents, GTK_ALIGN_CENTER);
    if (name) append(contents, icon(name, 16));
    if (text) append(contents, label(text));
    gtk_button_set_child(GTK_BUTTON(btn), contents);
    gtk_widget_set_valign(btn, GTK_ALIGN_CENTER);
    return btn;
}

GtkWidget *panel_title(const char *name, const char *title) {
    auto *row = box(GTK_ORIENTATION_HORIZONTAL, 9, "panel-title");
    if (name) append(row, style(icon(name, 19), "accent"));
    append(row, label(title));
    gtk_widget_set_hexpand(row, TRUE);
    return row;
}

GtkWidget *scroll(GtkWidget *child) {
    auto *widget = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(widget),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(widget), child);
    gtk_widget_set_vexpand(widget, TRUE);
    return widget;
}

// Bind a dashboard tile to its page in the surrounding application stack.
void link_to(GtkWidget *button, const char *page) {
    g_signal_connect(button, "clicked", G_CALLBACK(+[](GtkWidget *btn, gpointer target) {
        auto *stack = gtk_widget_get_ancestor(btn, GTK_TYPE_STACK);
        if (stack) gtk_stack_set_visible_child_name(GTK_STACK(stack), (const char *)target);
    }), (gpointer)page);
}
} // namespace ui
