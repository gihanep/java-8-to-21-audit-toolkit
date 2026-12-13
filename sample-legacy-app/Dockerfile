FROM openjdk:8-jdk-alpine
COPY target/legacy-orders-1.4.0.jar /app/app.jar
ENV JAVA_OPTS="-XX:+UseConcMarkSweepGC -XX:MaxPermSize=256m -XX:+PrintGCDetails"
ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar /app/app.jar"]
