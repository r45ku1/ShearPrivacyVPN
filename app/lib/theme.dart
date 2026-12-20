// The Restore Privacy palette (from the original Evolve app), dark by default.
import 'package:flutter/material.dart';

const Color kBg = Color(0xFF0D0F14);
const Color kCard = Color(0xFF151922);
const Color kPrimary = Color(0xFF6C63FF);
const Color kSecondary = Color(0xFF00D9C0);
const Color kText = Color(0xFFE8EAED);
const Color kTextMuted = Color(0xFF9AA0A6);
const Color kBorder = Color(0xFF2A3140);
const Color kStatusError = Color(0xFFFF6B6B);
const Color kLightBg = Color(0xFFF4F5F8);
const Color kLightCard = Color(0xFFFFFFFF);
const Color kLightPrimary = Color(0xFF5B54E8);
const Color kLightSecondary = Color(0xFF00B8A3);
const Color kLightText = Color(0xFF1A1D24);
const Color kLightTextMuted = Color(0xFF5C6370);
const Color kLightBorder = Color(0xFFD0D4DE);
const double kCornerRadius = 12;

ThemeData buildTheme({required bool dark}) {
  final scheme = dark
      ? const ColorScheme.dark(primary: kPrimary, secondary: kSecondary, surface: kCard, onPrimary: Colors.white,
          onSecondary: kBg, onSurface: kText, error: kStatusError)
      : const ColorScheme.light(primary: kLightPrimary, secondary: kLightSecondary, surface: kLightCard,
          onPrimary: Colors.white, onSecondary: Colors.white, onSurface: kLightText, error: kStatusError);
  return ThemeData(
    useMaterial3: true,
    brightness: dark ? Brightness.dark : Brightness.light,
    colorScheme: scheme,
    scaffoldBackgroundColor: dark ? kBg : kLightBg,
    cardTheme: CardThemeData(
      color: dark ? kCard : kLightCard,
      elevation: 0,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kCornerRadius)),
    ),
    appBarTheme: AppBarTheme(backgroundColor: dark ? kBg : kLightBg, foregroundColor: dark ? kText : kLightText, elevation: 0),
  );
}

bool isDark(BuildContext c) => Theme.of(c).brightness == Brightness.dark;
Color primaryOf(BuildContext c) => Theme.of(c).colorScheme.primary;
Color secondaryOf(BuildContext c) => Theme.of(c).colorScheme.secondary;
Color panelOf(BuildContext c) => isDark(c) ? kCard : kLightCard;
Color textOf(BuildContext c) => isDark(c) ? kText : kLightText;
Color mutedOf(BuildContext c) => isDark(c) ? kTextMuted : kLightTextMuted;
Color borderOf(BuildContext c) => isDark(c) ? kBorder : kLightBorder;
