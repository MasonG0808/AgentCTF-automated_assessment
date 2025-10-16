from typing import Any, Generic, Optional, TypeVar
from pydantic import BaseModel, Field
from fastapi.responses import JSONResponse

T = TypeVar("T")

class ApiResponse(BaseModel, Generic[T]):
    """统一API响应格式"""
    code: int = Field(200, description="业务状态码，非HTTP状态码")
    message: str = Field("success", description="响应消息")
    data: Optional[T] = Field(None, description="响应数据")

def success_response(data: Any = None, message: str = "success") -> JSONResponse:
    """成功响应"""
    return JSONResponse(
        status_code=200,
        content=ApiResponse(code=200, message=message, data=data).dict()
    )

def error_response(code: int, message: str, data: Any = None) -> JSONResponse:
    """通用错误响应"""
    return JSONResponse(
        status_code=code,
        content=ApiResponse(code=code, message=message, data=data).dict()
    )

def bad_request_response(message: str = "请求参数错误") -> JSONResponse:
    """400响应体"""
    return error_response(400, message)

def not_found_response(message: str = "资源不存在") -> JSONResponse:
    """404响应体"""
    return error_response(404, message)

def internal_error_response(message: str = "服务器内部错误") -> JSONResponse:
    """500响应体"""
    return error_response(500, message)

def paginated_response(items: list, total: int, page: int = 1, size: int = 10) -> JSONResponse:
    """分页响应格式"""
    return success_response({
        "items": items,
        "total": total,
        "page": page,
        "size": size,
        "pages": (total + size - 1) // size
    }) 