val bcVersion = "1.80"

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:$bcVersion")
    implementation(libs.bcpkix)
    // implementation("org.bouncycastle:bcprov-jdk15on:1.70")
}
