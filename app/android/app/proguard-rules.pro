# Shear Privacy VPN. The app uses Bouncy Castle's lightweight API directly (no JCA
# provider, no reflection), so R8 may shrink it freely. Parts of bcprov this app never
# loads refer to classes Android does not have; they are not warnings worth failing on.
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.bouncycastle.jce.provider.X509LDAPCertStoreSpi
-dontwarn org.bouncycastle.x509.util.LDAPStoreHelper
