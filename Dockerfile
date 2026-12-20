# 通用认证服务单镜像构建：www 为唯一宿主，同时提供 OIDC 端点、统一认证 API 与管理控制台。
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/ src/
# 只还原镜像需要的 www 项目；解决方案含测试工程，镜像上下文不复制 tests。
RUN dotnet restore src/www/www.csproj \
    && dotnet publish src/www/www.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
COPY --from=build /app/publish ./
USER app
ENTRYPOINT ["dotnet", "abcsxl.identity.www.dll"]
