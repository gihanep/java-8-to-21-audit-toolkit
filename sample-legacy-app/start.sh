#!/bin/sh
# Startup script kept from the Java 8 days
JAVA_OPTS="-server -Xms512m -Xmx1024m"
JAVA_OPTS="$JAVA_OPTS -XX:PermSize=128m -XX:+CMSParallelRemarkEnabled -XX:+UseParNewGC"
JAVA_OPTS="$JAVA_OPTS -XX:+AggressiveOpts -XX:+UseBiasedLocking -Xincgc"
# JAVA_OPTS="$JAVA_OPTS -XX:+UseConcMarkSweepGC"  (commented out, must not be reported)

exec java $JAVA_OPTS -Dhttps.protocols=SSLv3,TLSv1 -jar target/legacy-orders-1.4.0.jar
